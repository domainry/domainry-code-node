use anyhow::{Context, Result, ensure};
use domainry_code_protocol::{
    CommandId, NodeId, Runtime, RuntimeId, RuntimeLease, SafeCheckpoint, Snapshot, SnapshotId,
    WorkspaceId,
};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRuntime {
    pub runtime: Runtime,
    pub container_name: String,
    pub volume_name: String,
    pub secret_key: String,
    pub endpoint: Option<String>,
    pub last_checkpoint: Option<SafeCheckpoint>,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub snapshot: Snapshot,
    pub archive_path: PathBuf,
}

pub struct NodeStore {
    pool: SqlitePool,
}

impl NodeStore {
    pub async fn open(data_dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let options = SqliteConnectOptions::new()
            .filename(data_dir.join("node.db"))
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(30));
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;
        let store = Self { pool };
        store.create_schema().await?;
        Ok(store)
    }

    async fn create_schema(&self) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS node_identity (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                node_id TEXT NOT NULL
            )
            "#,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS workspace_fences (
                workspace_id TEXT PRIMARY KEY,
                fencing_token INTEGER NOT NULL
            )
            "#,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS runtimes (
                runtime_id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL UNIQUE,
                runtime_json TEXT NOT NULL,
                container_name TEXT NOT NULL UNIQUE,
                volume_name TEXT NOT NULL,
                secret_key TEXT NOT NULL,
                endpoint TEXT,
                checkpoint_json TEXT
            )
            "#,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS processed_commands (
                command_id TEXT PRIMARY KEY,
                processed_at INTEGER NOT NULL
            )
            "#,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                snapshot_json TEXT NOT NULL,
                archive_path TEXT NOT NULL
            )
            "#,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn node_id(&self) -> Result<NodeId> {
        let mut tx = self.pool.begin().await?;
        if let Some(value) =
            sqlx::query_scalar::<_, String>("SELECT node_id FROM node_identity WHERE singleton = 1")
                .fetch_optional(&mut *tx)
                .await?
        {
            tx.commit().await?;
            return Ok(NodeId(value));
        }
        let node_id = NodeId(format!("node_{}", uuid::Uuid::now_v7()));
        sqlx::query("INSERT INTO node_identity (singleton, node_id) VALUES (1, ?)")
            .bind(&node_id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(node_id)
    }

    pub async fn claim_lease(&self, lease: &RuntimeLease) -> Result<()> {
        let token = i64::try_from(lease.fencing_token).context("fencing token overflow")?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current = sqlx::query_scalar::<_, i64>(
            "SELECT fencing_token FROM workspace_fences WHERE workspace_id = ?",
        )
        .bind(&lease.workspace_id.0)
        .fetch_optional(&mut *tx)
        .await?;
        ensure!(
            current.is_none_or(|current| token >= current),
            "stale Runtime fencing token"
        );
        sqlx::query(
            "INSERT INTO workspace_fences (workspace_id, fencing_token) VALUES (?, ?) ON CONFLICT(workspace_id) DO UPDATE SET fencing_token = excluded.fencing_token",
        )
        .bind(&lease.workspace_id.0)
        .bind(token)
        .execute(&mut *tx)
        .await?;
        let conflicting = sqlx::query_scalar::<_, String>(
            "SELECT runtime_id FROM runtimes WHERE workspace_id = ? AND runtime_id != ?",
        )
        .bind(&lease.workspace_id.0)
        .bind(&lease.runtime_id.0)
        .fetch_optional(&mut *tx)
        .await?;
        ensure!(conflicting.is_none(), "Workspace already has a Runtime");
        tx.commit().await?;
        Ok(())
    }

    pub async fn save_runtime(&self, stored: &StoredRuntime) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO runtimes (
                runtime_id, workspace_id, runtime_json, container_name,
                volume_name, secret_key, endpoint, checkpoint_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(runtime_id) DO UPDATE SET
                runtime_json = excluded.runtime_json,
                container_name = excluded.container_name,
                volume_name = excluded.volume_name,
                secret_key = excluded.secret_key,
                endpoint = excluded.endpoint,
                checkpoint_json = excluded.checkpoint_json
            "#,
        )
        .bind(&stored.runtime.runtime_id.0)
        .bind(&stored.runtime.workspace_id.0)
        .bind(serde_json::to_string(&stored.runtime)?)
        .bind(&stored.container_name)
        .bind(&stored.volume_name)
        .bind(&stored.secret_key)
        .bind(&stored.endpoint)
        .bind(
            stored
                .last_checkpoint
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn runtime(&self, runtime_id: &RuntimeId) -> Result<Option<StoredRuntime>> {
        let row = sqlx::query(
            r#"
            SELECT runtime_json, container_name, volume_name, secret_key, endpoint, checkpoint_json
            FROM runtimes WHERE runtime_id = ?
            "#,
        )
        .bind(&runtime_id.0)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(StoredRuntime {
                runtime: serde_json::from_str(&row.try_get::<String, _>("runtime_json")?)?,
                container_name: row.try_get("container_name")?,
                volume_name: row.try_get("volume_name")?,
                secret_key: row.try_get("secret_key")?,
                endpoint: row.try_get("endpoint")?,
                last_checkpoint: row
                    .try_get::<Option<String>, _>("checkpoint_json")?
                    .map(|json| serde_json::from_str(&json))
                    .transpose()?,
            })
        })
        .transpose()
    }

    pub async fn delete_runtime(&self, runtime_id: &RuntimeId) -> Result<()> {
        sqlx::query("DELETE FROM runtimes WHERE runtime_id = ?")
            .bind(&runtime_id.0)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn cleanup_deleted_runtimes(&self) -> Result<()> {
        for stored in self.list_runtimes().await? {
            if stored.runtime.status == domainry_code_protocol::RuntimeStatus::Deleting {
                self.delete_runtime(&stored.runtime.runtime_id).await?;
            }
        }
        Ok(())
    }

    pub async fn list_runtimes(&self) -> Result<Vec<StoredRuntime>> {
        let ids =
            sqlx::query_scalar::<_, String>("SELECT runtime_id FROM runtimes ORDER BY runtime_id")
                .fetch_all(&self.pool)
                .await?;
        let mut runtimes = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(runtime) = self.runtime(&RuntimeId(id)).await? {
                runtimes.push(runtime);
            }
        }
        Ok(runtimes)
    }

    pub async fn save_snapshot(&self, stored: &StoredSnapshot) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO snapshots (snapshot_id, workspace_id, snapshot_json, archive_path)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(snapshot_id) DO UPDATE SET
                workspace_id = excluded.workspace_id,
                snapshot_json = excluded.snapshot_json,
                archive_path = excluded.archive_path
            "#,
        )
        .bind(&stored.snapshot.snapshot_id.0)
        .bind(&stored.snapshot.workspace_id.0)
        .bind(serde_json::to_string(&stored.snapshot)?)
        .bind(stored.archive_path.to_string_lossy().as_ref())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn snapshot(&self, snapshot_id: &SnapshotId) -> Result<Option<StoredSnapshot>> {
        let row =
            sqlx::query("SELECT snapshot_json, archive_path FROM snapshots WHERE snapshot_id = ?")
                .bind(&snapshot_id.0)
                .fetch_optional(&self.pool)
                .await?;
        row.map(|row| {
            Ok(StoredSnapshot {
                snapshot: serde_json::from_str(&row.try_get::<String, _>("snapshot_json")?)?,
                archive_path: PathBuf::from(row.try_get::<String, _>("archive_path")?),
            })
        })
        .transpose()
    }

    pub async fn list_snapshots(&self) -> Result<Vec<StoredSnapshot>> {
        let ids = sqlx::query_scalar::<_, String>(
            "SELECT snapshot_id FROM snapshots ORDER BY snapshot_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut snapshots = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(snapshot) = self.snapshot(&SnapshotId(id)).await? {
                snapshots.push(snapshot);
            }
        }
        Ok(snapshots)
    }

    pub async fn workspace_runtime(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<StoredRuntime>> {
        let id = sqlx::query_scalar::<_, String>(
            "SELECT runtime_id FROM runtimes WHERE workspace_id = ?",
        )
        .bind(&workspace_id.0)
        .fetch_optional(&self.pool)
        .await?;
        match id {
            Some(id) => self.runtime(&RuntimeId(id)).await,
            None => Ok(None),
        }
    }

    pub async fn command_processed(&self, command_id: &CommandId) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM processed_commands WHERE command_id = ?)",
        )
        .bind(&command_id.0)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn mark_command_processed(&self, command_id: &CommandId) -> Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        sqlx::query(
            "INSERT OR IGNORE INTO processed_commands (command_id, processed_at) VALUES (?, ?)",
        )
        .bind(&command_id.0)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
