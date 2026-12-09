use anyhow::{Context, Result, ensure};
use praxis_protocol::{
    CommandId, NodeId, Runtime, RuntimeId, RuntimeLease, SafeCheckpoint, Snapshot, SnapshotId,
};
use std::path::{Path, PathBuf};
use tokio_rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

#[derive(Debug, Clone)]
pub struct StoredRuntime {
    pub runtime: Runtime,
    pub container_name: String,
    pub volume_name: String,
    pub secret_key: crate::access::RuntimeAccessSecret,
    pub endpoint: Option<String>,
    pub last_checkpoint: Option<SafeCheckpoint>,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub snapshot: Snapshot,
    pub archive_path: PathBuf,
}

struct RuntimeRow {
    runtime_json: String,
    container_name: String,
    volume_name: String,
    secret_key: String,
    endpoint: Option<String>,
    checkpoint_json: Option<String>,
}

struct SnapshotRow {
    snapshot_json: String,
    archive_path: String,
}

enum LeaseClaim {
    Accepted,
    Stale,
    OwnerConflict,
}

pub struct NodeStore {
    connection: Connection,
}

impl NodeStore {
    pub async fn open(data_dir: PathBuf) -> Result<Self> {
        crate::secure_file::prepare_private_directory(&data_dir, "Node data directory")?;
        let canonical_data_dir =
            std::fs::canonicalize(&data_dir).context("resolve Node data directory")?;
        let database_path = canonical_data_dir.join("node.db");
        prepare_private_database_file(&database_path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let connection = Connection::open_with_flags(&database_path, flags)
            .await
            .context("open Node database")?;
        let store = Self { connection };
        store.create_schema().await?;
        Ok(store)
    }

    async fn create_schema(&self) -> Result<()> {
        self.connection
            .call(|connection| {
                connection.pragma_update(None, "foreign_keys", "ON")?;
                connection.pragma_update(None, "journal_mode", "WAL")?;
                connection.busy_timeout(std::time::Duration::from_secs(30))?;
                connection.execute_batch(
                    r#"
                    BEGIN IMMEDIATE;
                    CREATE TABLE IF NOT EXISTS node_identity (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        node_id TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS runtime_owner_fences (
                        runtime_owner_key TEXT PRIMARY KEY,
                        fencing_token INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS runtime_instances (
                        runtime_id TEXT PRIMARY KEY,
                        runtime_owner_key TEXT NOT NULL UNIQUE,
                        runtime_json TEXT NOT NULL,
                        container_name TEXT NOT NULL UNIQUE,
                        volume_name TEXT NOT NULL,
                        secret_key TEXT NOT NULL,
                        endpoint TEXT,
                        checkpoint_json TEXT
                    );
                    CREATE TABLE IF NOT EXISTS processed_commands (
                        command_id TEXT PRIMARY KEY,
                        processed_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS runtime_snapshots (
                        snapshot_id TEXT PRIMARY KEY,
                        runtime_owner_key TEXT NOT NULL,
                        runtime_id TEXT NOT NULL,
                        snapshot_json TEXT NOT NULL,
                        archive_path TEXT NOT NULL
                    );
                    COMMIT;
                    "#,
                )?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(())
            })
            .await?;
        Ok(())
    }

    pub async fn node_id(&self) -> Result<NodeId> {
        self.resolve_node_id(None).await
    }

    pub async fn resolve_node_id(&self, configured: Option<String>) -> Result<NodeId> {
        let configured = configured
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if let Some(value) = configured.as_deref() {
            anyhow::ensure!(
                value.len() <= 128
                    && value.bytes().all(|byte| byte.is_ascii_alphanumeric()
                        || matches!(byte, b'-' | b'_' | b'.' | b':')),
                "configured Node ID is invalid"
            );
        }
        let generated = configured
            .clone()
            .unwrap_or_else(|| format!("node_{}", uuid::Uuid::now_v7()));
        let node_id = self
            .connection
            .call(move |connection| {
                let transaction =
                    connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                if let Some(node_id) = transaction
                    .query_row(
                        "SELECT node_id FROM node_identity WHERE singleton = 1",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                {
                    transaction.commit()?;
                    return Ok(node_id);
                }
                transaction.execute(
                    "INSERT INTO node_identity (singleton, node_id) VALUES (1, ?1)",
                    params![generated],
                )?;
                transaction.commit()?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(generated)
            })
            .await?;
        if configured
            .as_deref()
            .is_some_and(|expected| expected != node_id)
        {
            anyhow::bail!("configured Node ID does not match persisted Node identity");
        }
        Ok(NodeId(node_id))
    }

    pub async fn claim_lease(&self, lease: &RuntimeLease) -> Result<()> {
        let token = i64::try_from(lease.fencing_token).context("fencing token overflow")?;
        let runtime_owner_key = lease.runtime_owner_key.0.clone();
        let runtime_id = lease.runtime_id.0.clone();
        let outcome = self
            .connection
            .call(move |connection| {
                let transaction =
                    connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let current = transaction
                    .query_row(
                        "SELECT fencing_token FROM runtime_owner_fences WHERE runtime_owner_key = ?1",
                        params![runtime_owner_key],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?;
                if current.is_some_and(|current| token < current) {
                    return Ok(LeaseClaim::Stale);
                }
                let conflicting = transaction
                    .query_row(
                        "SELECT runtime_id FROM runtime_instances WHERE runtime_owner_key = ?1 AND runtime_id != ?2",
                        params![runtime_owner_key, runtime_id],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                if conflicting.is_some() {
                    return Ok(LeaseClaim::OwnerConflict);
                }
                transaction.execute(
                    "INSERT INTO runtime_owner_fences (runtime_owner_key, fencing_token) VALUES (?1, ?2) ON CONFLICT(runtime_owner_key) DO UPDATE SET fencing_token = excluded.fencing_token",
                    params![runtime_owner_key, token],
                )?;
                transaction.commit()?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(LeaseClaim::Accepted)
            })
            .await?;
        ensure!(
            !matches!(outcome, LeaseClaim::Stale),
            "stale Runtime fencing token"
        );
        ensure!(
            !matches!(outcome, LeaseClaim::OwnerConflict),
            "Runtime owner already has a different Runtime"
        );
        Ok(())
    }

    pub async fn save_runtime(&self, stored: &StoredRuntime) -> Result<()> {
        let runtime_id = stored.runtime.runtime_id.0.clone();
        let runtime_owner_key = stored.runtime.runtime_owner_key.0.clone();
        let runtime_json = serde_json::to_string(&stored.runtime)?;
        let container_name = stored.container_name.clone();
        let volume_name = stored.volume_name.clone();
        let secret_key = stored.secret_key.clone();
        let endpoint = stored.endpoint.clone();
        let checkpoint_json = stored
            .last_checkpoint
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        self.connection
            .call(move |connection| {
                connection.execute(
                    r#"
                    INSERT INTO runtime_instances (
                        runtime_id, runtime_owner_key, runtime_json, container_name,
                        volume_name, secret_key, endpoint, checkpoint_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(runtime_id) DO UPDATE SET
                        runtime_json = excluded.runtime_json,
                        container_name = excluded.container_name,
                        volume_name = excluded.volume_name,
                        secret_key = excluded.secret_key,
                        endpoint = excluded.endpoint,
                        checkpoint_json = excluded.checkpoint_json
                    "#,
                    params![
                        runtime_id,
                        runtime_owner_key,
                        runtime_json,
                        container_name,
                        volume_name,
                        secret_key.expose(),
                        endpoint,
                        checkpoint_json
                    ],
                )?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(())
            })
            .await?;
        Ok(())
    }

    pub async fn runtime(&self, runtime_id: &RuntimeId) -> Result<Option<StoredRuntime>> {
        let runtime_id = runtime_id.0.clone();
        let row = self
            .connection
            .call(move |connection| {
                connection
                    .query_row(
                        r#"
                        SELECT runtime_json, container_name, volume_name, secret_key, endpoint, checkpoint_json
                        FROM runtime_instances WHERE runtime_id = ?1
                        "#,
                        params![runtime_id],
                        runtime_row,
                    )
                    .optional()
            })
            .await?;
        row.map(decode_runtime_row).transpose()
    }

    pub async fn delete_runtime(&self, runtime_id: &RuntimeId) -> Result<()> {
        let runtime_id = runtime_id.0.clone();
        self.connection
            .call(move |connection| {
                connection.execute(
                    "DELETE FROM runtime_instances WHERE runtime_id = ?1",
                    params![runtime_id],
                )?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(())
            })
            .await?;
        Ok(())
    }

    pub async fn cleanup_deleted_runtimes(&self) -> Result<()> {
        for stored in self.list_runtimes().await? {
            if stored.runtime.status == praxis_protocol::RuntimeStatus::Deleting {
                self.delete_runtime(&stored.runtime.runtime_id).await?;
            }
        }
        Ok(())
    }

    pub async fn list_runtimes(&self) -> Result<Vec<StoredRuntime>> {
        let rows = self
            .connection
            .call(|connection| {
                let mut statement = connection.prepare(
                    r#"
                    SELECT runtime_json, container_name, volume_name, secret_key, endpoint, checkpoint_json
                    FROM runtime_instances ORDER BY runtime_id
                    "#,
                )?;
                statement
                    .query_map([], runtime_row)?
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .await?;
        rows.into_iter().map(decode_runtime_row).collect()
    }

    pub async fn save_snapshot(&self, stored: &StoredSnapshot) -> Result<()> {
        let snapshot_id = stored.snapshot.snapshot_id.0.clone();
        let runtime_owner_key = stored.snapshot.runtime_owner_key.0.clone();
        let runtime_id = stored.snapshot.runtime_id.0.clone();
        let snapshot_json = serde_json::to_string(&stored.snapshot)?;
        let archive_path = stored.archive_path.to_string_lossy().into_owned();
        self.connection
            .call(move |connection| {
                connection.execute(
                    r#"
                    INSERT INTO runtime_snapshots (
                        snapshot_id, runtime_owner_key, runtime_id, snapshot_json, archive_path
                    ) VALUES (?1, ?2, ?3, ?4, ?5)
                    ON CONFLICT(snapshot_id) DO UPDATE SET
                        runtime_owner_key = excluded.runtime_owner_key,
                        runtime_id = excluded.runtime_id,
                        snapshot_json = excluded.snapshot_json,
                        archive_path = excluded.archive_path
                    "#,
                    params![
                        snapshot_id,
                        runtime_owner_key,
                        runtime_id,
                        snapshot_json,
                        archive_path
                    ],
                )?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(())
            })
            .await?;
        Ok(())
    }

    pub async fn snapshot(&self, snapshot_id: &SnapshotId) -> Result<Option<StoredSnapshot>> {
        let snapshot_id = snapshot_id.0.clone();
        let row = self
            .connection
            .call(move |connection| {
                connection
                    .query_row(
                        "SELECT snapshot_json, archive_path FROM runtime_snapshots WHERE snapshot_id = ?1",
                        params![snapshot_id],
                        snapshot_row,
                    )
                    .optional()
            })
            .await?;
        row.map(decode_snapshot_row).transpose()
    }

    pub async fn list_snapshots(&self) -> Result<Vec<StoredSnapshot>> {
        let rows = self
            .connection
            .call(|connection| {
                let mut statement = connection.prepare(
                    "SELECT snapshot_json, archive_path FROM runtime_snapshots ORDER BY snapshot_id",
                )?;
                statement
                    .query_map([], snapshot_row)?
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .await?;
        rows.into_iter().map(decode_snapshot_row).collect()
    }

    pub async fn command_processed(&self, command_id: &CommandId) -> Result<bool> {
        let command_id = command_id.0.clone();
        let processed = self
            .connection
            .call(move |connection| {
                connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM processed_commands WHERE command_id = ?1)",
                    params![command_id],
                    |row| row.get::<_, bool>(0),
                )
            })
            .await?;
        Ok(processed)
    }

    pub async fn mark_command_processed(&self, command_id: &CommandId) -> Result<()> {
        let command_id = command_id.0.clone();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        self.connection
            .call(move |connection| {
                connection.execute(
                    "INSERT OR IGNORE INTO processed_commands (command_id, processed_at) VALUES (?1, ?2)",
                    params![command_id, now],
                )?;
                Ok::<_, tokio_rusqlite::rusqlite::Error>(())
            })
            .await?;
        Ok(())
    }
}

fn runtime_row(
    row: &tokio_rusqlite::rusqlite::Row<'_>,
) -> tokio_rusqlite::rusqlite::Result<RuntimeRow> {
    Ok(RuntimeRow {
        runtime_json: row.get(0)?,
        container_name: row.get(1)?,
        volume_name: row.get(2)?,
        secret_key: row.get(3)?,
        endpoint: row.get(4)?,
        checkpoint_json: row.get(5)?,
    })
}

fn decode_runtime_row(row: RuntimeRow) -> Result<StoredRuntime> {
    Ok(StoredRuntime {
        runtime: serde_json::from_str(&row.runtime_json)?,
        container_name: row.container_name,
        volume_name: row.volume_name,
        secret_key: crate::access::RuntimeAccessSecret::from_encoded(row.secret_key)?,
        endpoint: row.endpoint,
        last_checkpoint: row
            .checkpoint_json
            .map(|json| serde_json::from_str(&json))
            .transpose()?,
    })
}

fn snapshot_row(
    row: &tokio_rusqlite::rusqlite::Row<'_>,
) -> tokio_rusqlite::rusqlite::Result<SnapshotRow> {
    Ok(SnapshotRow {
        snapshot_json: row.get(0)?,
        archive_path: row.get(1)?,
    })
}

fn decode_snapshot_row(row: SnapshotRow) -> Result<StoredSnapshot> {
    Ok(StoredSnapshot {
        snapshot: serde_json::from_str(&row.snapshot_json)?,
        archive_path: PathBuf::from(row.archive_path),
    })
}

fn prepare_private_database_file(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "Node database must be a regular file"
            );
            validate_database_permissions(&metadata)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            }
            let file = options.open(path).context("create Node database")?;
            file.sync_all().context("sync Node database")?;
            validate_database_permissions(&file.metadata()?)?;
        }
        Err(error) => return Err(error).context("inspect Node database"),
    }
    Ok(())
}

fn validate_database_permissions(metadata: &std::fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "Node database must not be accessible by group or other users"
        );
        ensure!(
            metadata.nlink() == 1,
            "Node database must have exactly one hard link"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{NodeStore, StoredRuntime, StoredSnapshot};
    use praxis_protocol::{
        CommandId, LeaseId, NodeId, OciImage, Runtime, RuntimeDriverKind, RuntimeId, RuntimeLease,
        RuntimeOwnerKey, RuntimeResources, RuntimeSpec, RuntimeStatus, SafeCheckpoint, Snapshot,
        SnapshotId, SnapshotStatus, UnixMillis,
    };
    use std::path::PathBuf;

    #[tokio::test]
    async fn state_round_trips_and_rejects_stale_or_conflicting_leases() {
        let directory = test_directory("round-trip");
        let store = NodeStore::open(directory.clone()).await.unwrap();
        let first_node_id = store.node_id().await.unwrap();
        assert_eq!(store.node_id().await.unwrap(), first_node_id);

        let current_lease = lease("owner-a", "runtime-a", 2);
        store.claim_lease(&current_lease).await.unwrap();
        assert!(
            store
                .claim_lease(&lease("owner-a", "runtime-a", 1))
                .await
                .unwrap_err()
                .to_string()
                .contains("stale Runtime fencing token")
        );

        let runtime = stored_runtime(current_lease.clone());
        store.save_runtime(&runtime).await.unwrap();
        assert_eq!(
            store
                .runtime(&runtime.runtime.runtime_id)
                .await
                .unwrap()
                .unwrap()
                .runtime,
            runtime.runtime
        );
        assert_eq!(store.list_runtimes().await.unwrap().len(), 1);
        assert!(
            store
                .claim_lease(&lease("owner-a", "runtime-b", 3))
                .await
                .unwrap_err()
                .to_string()
                .contains("Runtime owner already has a different Runtime")
        );

        let command_id = CommandId("command-a".into());
        assert!(!store.command_processed(&command_id).await.unwrap());
        store.mark_command_processed(&command_id).await.unwrap();
        assert!(store.command_processed(&command_id).await.unwrap());

        let snapshot = StoredSnapshot {
            snapshot: Snapshot {
                snapshot_id: SnapshotId("snapshot-a".into()),
                runtime_owner_key: RuntimeOwnerKey("owner-a".into()),
                runtime_id: RuntimeId("runtime-a".into()),
                source_node_id: NodeId("node-a".into()),
                fencing_token: 1,
                checkpoint: checkpoint(),
                status: SnapshotStatus::Ready,
                artifact_upload_id: Some("upload-a".into()),
                content_digest: Some("sha256:digest".into()),
                size_bytes: Some(123),
                created_at: UnixMillis(10),
            },
            archive_path: PathBuf::from("/private/snapshot-a.tar.zst"),
        };
        store.save_snapshot(&snapshot).await.unwrap();
        assert_eq!(
            store
                .snapshot(&snapshot.snapshot.snapshot_id)
                .await
                .unwrap()
                .unwrap()
                .snapshot,
            snapshot.snapshot
        );
        assert_eq!(store.list_snapshots().await.unwrap().len(), 1);

        close_and_remove(store, directory).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn database_is_private_and_unsafe_files_are_rejected() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let private_directory = test_directory("permissions");
        let store = NodeStore::open(private_directory.clone()).await.unwrap();
        let mode = std::fs::metadata(private_directory.join("node.db"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        close_and_remove(store, private_directory).await;

        let symlink_directory = test_directory("symlink");
        std::fs::create_dir_all(&symlink_directory).unwrap();
        std::fs::set_permissions(&symlink_directory, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let target = symlink_directory.join("target.db");
        std::fs::write(&target, []).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, symlink_directory.join("node.db")).unwrap();
        assert!(NodeStore::open(symlink_directory.clone()).await.is_err());
        std::fs::remove_dir_all(symlink_directory).unwrap();

        let public_directory = test_directory("public-file");
        std::fs::create_dir_all(&public_directory).unwrap();
        std::fs::set_permissions(&public_directory, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let database = public_directory.join("node.db");
        std::fs::write(&database, []).unwrap();
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(NodeStore::open(public_directory.clone()).await.is_err());
        std::fs::remove_dir_all(public_directory).unwrap();
    }

    fn lease(runtime_owner_key: &str, runtime_id: &str, fencing_token: u64) -> RuntimeLease {
        RuntimeLease {
            lease_id: LeaseId(format!("lease-{fencing_token}")),
            runtime_owner_key: RuntimeOwnerKey(runtime_owner_key.into()),
            runtime_id: RuntimeId(runtime_id.into()),
            node_id: NodeId("node-a".into()),
            fencing_token,
            issued_at: UnixMillis(1),
            expires_at: UnixMillis(100),
        }
    }

    fn stored_runtime(lease: RuntimeLease) -> StoredRuntime {
        StoredRuntime {
            runtime: Runtime {
                runtime_id: lease.runtime_id.clone(),
                runtime_owner_key: lease.runtime_owner_key.clone(),
                node_id: lease.node_id.clone(),
                spec: RuntimeSpec {
                    driver: RuntimeDriverKind::Docker,
                    image: OciImage {
                        reference: "registry.example/runtime".into(),
                        digest: "sha256:digest".into(),
                    },
                    resources: RuntimeResources {
                        cpu_millis: 1_000,
                        memory_bytes: 1_073_741_824,
                        volume_bytes: 10_737_418_240,
                        pids_limit: 256,
                    },
                    security_profile_revision: "runtime-security-v1".into(),
                    network_policy_revision: "runtime-network-v1".into(),
                },
                status: RuntimeStatus::Ready,
                lease,
                created_at: UnixMillis(1),
                updated_at: UnixMillis(2),
            },
            container_name: "runtime-a".into(),
            volume_name: "runtime-a-data".into(),
            secret_key: crate::access::RuntimeAccessSecret::generate().unwrap(),
            endpoint: Some("http://127.0.0.1:32000".into()),
            last_checkpoint: Some(checkpoint()),
        }
    }

    fn checkpoint() -> SafeCheckpoint {
        SafeCheckpoint {
            checkpoint_id: "checkpoint-a".into(),
            created_at: UnixMillis(2),
        }
    }

    fn test_directory(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "praxis-node-state-{label}-{}",
            uuid::Uuid::now_v7()
        ))
    }

    async fn close_and_remove(store: NodeStore, directory: PathBuf) {
        store.connection.close().await.unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }
}
