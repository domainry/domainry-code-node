use anyhow::{Context, Result, ensure};
use std::fs::{Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;

pub fn prepare_private_directory(path: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_directory_metadata(&metadata, label),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match std::fs::symlink_metadata(parent) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    prepare_private_directory(parent, label)?;
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspect {label} parent {}", parent.display()));
                }
            }
            validated_parent_metadata(path, label)?;
            #[allow(unused_mut)]
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(path)
                .with_context(|| format!("create {label} {}", path.display()))?;
            let metadata = std::fs::symlink_metadata(path)?;
            validate_private_directory_metadata(&metadata, label)
        }
        Err(error) => Err(error).with_context(|| format!("inspect {label} {}", path.display())),
    }
}

pub fn read_private_string(path: &Path, label: &str, limit: usize) -> Result<Zeroizing<String>> {
    let mut bytes = read_file(path, label, limit, true)?;
    std::str::from_utf8(&bytes).with_context(|| format!("{label} must be UTF-8"))?;
    let text = String::from_utf8(std::mem::take(&mut bytes))
        .expect("private file UTF-8 was validated before conversion");
    Ok(Zeroizing::new(text))
}

pub fn read_public_bytes(path: &Path, label: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = read_file(path, label, limit, false)?;
    Ok(std::mem::take(&mut bytes))
}

pub fn write_private_new(path: &Path, label: &str, bytes: &[u8], limit: usize) -> Result<()> {
    ensure!(!bytes.is_empty(), "{label} cannot be empty");
    ensure!(bytes.len() <= limit, "{label} exceeds {limit} bytes");
    validated_parent_metadata(path, label)?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {label} {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write {label} {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync {label} {}", path.display()))?;
    validate_metadata(&file.metadata()?, label, true)?;
    #[cfg(windows)]
    ensure!(
        windows_file_snapshot(&file)?.links == 1,
        "{label} must have exactly one hard link"
    );
    Ok(())
}

pub fn replace_private_file(path: &Path, label: &str, bytes: &[u8], limit: usize) -> Result<()> {
    ensure!(!bytes.is_empty(), "{label} cannot be empty");
    ensure!(bytes.len() <= limit, "{label} exceeds {limit} bytes");
    validated_parent_metadata(path, label)?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        ensure!(
            !metadata.file_type().is_symlink() && metadata.is_file(),
            "{label} destination is unsafe"
        );
        validate_metadata(&metadata, label, true)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("private file name is invalid")?;
    let temporary = path.with_file_name(format!(".{file_name}.{}.tmp", uuid::Uuid::now_v7()));
    let result = (|| {
        write_private_new(&temporary, label, bytes, limit)?;
        #[cfg(windows)]
        replace_windows_file(path, &temporary, label)?;
        #[cfg(not(windows))]
        std::fs::rename(&temporary, path)
            .with_context(|| format!("replace {label} {}", path.display()))?;
        #[cfg(unix)]
        {
            let parent = std::fs::File::open(path.parent().unwrap_or_else(|| Path::new(".")))?;
            parent.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(windows)]
fn replace_windows_file(path: &Path, replacement: &Path, label: &str) -> Result<()> {
    if !path.exists() {
        return std::fs::rename(replacement, path)
            .with_context(|| format!("replace {label} {}", path.display()));
    }
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{REPLACEFILE_IGNORE_MERGE_ERRORS, ReplaceFileW};
    use windows::core::PCWSTR;

    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let replacement: Vec<u16> = replacement
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        ReplaceFileW(
            PCWSTR(path.as_ptr()),
            PCWSTR(replacement.as_ptr()),
            PCWSTR::null(),
            REPLACEFILE_IGNORE_MERGE_ERRORS,
            None,
            None,
        )
    }
    .with_context(|| format!("replace {label}"))
}

fn read_file(path: &Path, label: &str, limit: usize, private: bool) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(limit > 0, "{label} size limit must be positive");
    let parent_before = validated_parent_metadata(path, label)?;
    #[cfg(windows)]
    let parent_identity_before =
        windows_path_snapshot(path.parent().unwrap_or_else(|| Path::new(".")), true)?;
    let path_metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("{label} is unavailable"))?;
    ensure!(
        !path_metadata.file_type().is_symlink(),
        "{label} must not be a symbolic link"
    );
    validate_metadata(&path_metadata, label, private)?;
    #[cfg(windows)]
    let path_identity_before = windows_path_snapshot(path, false)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("open {label}"))?;
    let opened_metadata = file.metadata()?;
    validate_metadata(&opened_metadata, label, private)?;
    ensure_same_file(&path_metadata, &opened_metadata, label)?;
    #[cfg(windows)]
    let opened_identity = {
        let identity = windows_file_snapshot(&file)?;
        ensure!(
            identity.links == 1 && identity == path_identity_before,
            "{label} changed while opening"
        );
        identity
    };
    ensure!(
        opened_metadata.len() <= limit as u64,
        "{label} exceeds {limit} bytes"
    );

    let mut bytes = Zeroizing::new(Vec::with_capacity(opened_metadata.len() as usize));
    std::io::Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {label}"))?;
    ensure!(bytes.len() <= limit, "{label} exceeds {limit} bytes");

    let opened_after = file.metadata()?;
    validate_metadata(&opened_after, label, private)?;
    ensure_same_file(&opened_metadata, &opened_after, label)?;
    let path_after = std::fs::symlink_metadata(path)
        .with_context(|| format!("{label} became unavailable while reading"))?;
    ensure!(
        !path_after.file_type().is_symlink(),
        "{label} changed to a symbolic link while reading"
    );
    validate_metadata(&path_after, label, private)?;
    ensure_same_file(&opened_after, &path_after, label)?;
    let parent_after = validated_parent_metadata(path, label)?;
    ensure_same_file(&parent_before, &parent_after, label)?;
    #[cfg(windows)]
    {
        ensure!(
            windows_path_snapshot(path, false)? == opened_identity,
            "{label} path changed while reading"
        );
        ensure!(
            windows_path_snapshot(path.parent().unwrap_or_else(|| Path::new(".")), true,)?
                == parent_identity_before,
            "{label} directory changed while reading"
        );
    }
    Ok(bytes)
}

fn validated_parent_metadata(path: &Path, label: &str) -> Result<Metadata> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = std::fs::symlink_metadata(parent)
        .with_context(|| format!("{label} directory is unavailable"))?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "{label} directory must not be a symbolic link"
    );
    ensure!(metadata.is_dir(), "{label} parent must be a directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o022 == 0,
            "{label} directory must not be writable by group or others"
        );
    }
    Ok(metadata)
}

fn validate_private_directory_metadata(metadata: &Metadata, label: &str) -> Result<()> {
    ensure!(
        !metadata.file_type().is_symlink(),
        "{label} must not be a symbolic link"
    );
    ensure!(metadata.is_dir(), "{label} must be a directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "{label} must not be accessible by group or others"
        );
    }
    Ok(())
}

fn validate_metadata(metadata: &Metadata, label: &str, private: bool) -> Result<()> {
    ensure!(metadata.is_file(), "{label} path must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let forbidden = if private { 0o077 } else { 0o022 };
        ensure!(
            metadata.nlink() == 1 && metadata.permissions().mode() & forbidden == 0,
            "{label} has unsafe permissions"
        );
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn ensure_same_file(before: &Metadata, opened: &Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            before.dev() == opened.dev()
                && before.ino() == opened.ino()
                && before.nlink() == opened.nlink()
                && before.mode() == opened.mode()
                && before.uid() == opened.uid()
                && before.gid() == opened.gid()
                && before.len() == opened.len()
                && before.mtime() == opened.mtime()
                && before.mtime_nsec() == opened.mtime_nsec()
                && before.ctime() == opened.ctime()
                && before.ctime_nsec() == opened.ctime_nsec(),
            "{label} changed while opening"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            before.file_attributes() == opened.file_attributes()
                && before.file_size() == opened.file_size()
                && before.creation_time() == opened.creation_time()
                && before.last_write_time() == opened.last_write_time(),
            "{label} changed while opening"
        );
    }
    #[cfg(not(any(unix, windows)))]
    {
        ensure!(
            before.len() == opened.len() && before.modified().ok() == opened.modified().ok(),
            "{label} changed while opening"
        );
    }
    Ok(())
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowsFileSnapshot {
    volume: u32,
    index: u64,
    links: u32,
    attributes: u32,
    size: u64,
    modified: u64,
}

#[cfg(windows)]
fn windows_path_snapshot(path: &Path, directory: bool) -> Result<WindowsFileSnapshot> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let mut options = OpenOptions::new();
    options.read(true);
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT.0;
    if directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS.0;
    }
    options.custom_flags(flags);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        !metadata.file_type().is_symlink()
            && if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            },
        "Protected path changed to an unsupported file type"
    );
    windows_file_snapshot(&file)
}

#[cfg(windows)]
fn windows_file_snapshot(file: &std::fs::File) -> Result<WindowsFileSnapshot> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    let handle = HANDLE(file.as_raw_handle().cast());
    unsafe { GetFileInformationByHandle(handle, &mut information)? };
    Ok(WindowsFileSnapshot {
        volume: information.dwVolumeSerialNumber,
        index: u64::from(information.nFileIndexHigh) << 32 | u64::from(information.nFileIndexLow),
        links: information.nNumberOfLinks,
        attributes: information.dwFileAttributes,
        size: u64::from(information.nFileSizeHigh) << 32 | u64::from(information.nFileSizeLow),
        modified: u64::from(information.ftLastWriteTime.dwHighDateTime) << 32
            | u64::from(information.ftLastWriteTime.dwLowDateTime),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_CREDENTIAL_BYTES, prepare_private_directory, read_private_string, read_public_bytes,
        replace_private_file, write_private_new,
    };
    use std::path::PathBuf;

    fn private_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "praxis-node-secure-file-{name}-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }

    #[test]
    fn private_file_round_trip_and_permissions() {
        let directory = private_directory("round-trip");
        let path = directory.join("token");
        write_private_new(&path, "test token", b"secret\n", MAX_CREDENTIAL_BYTES).unwrap();
        assert_eq!(
            read_private_string(&path, "test token", MAX_CREDENTIAL_BYTES)
                .unwrap()
                .as_str(),
            "secret\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn private_file_replacement_is_atomic_and_keeps_permissions() {
        let directory = private_directory("replace");
        let path = directory.join("policy.json");
        replace_private_file(&path, "policy", br#"{"version":1}"#, MAX_CREDENTIAL_BYTES).unwrap();
        replace_private_file(&path, "policy", br#"{"version":2}"#, MAX_CREDENTIAL_BYTES).unwrap();
        assert_eq!(
            read_private_string(&path, "policy", MAX_CREDENTIAL_BYTES)
                .unwrap()
                .as_str(),
            r#"{"version":2}"#
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_file_rejects_symlink_and_unsafe_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = private_directory("negative");
        let target = directory.join("target");
        write_private_new(&target, "target", b"secret", MAX_CREDENTIAL_BYTES).unwrap();
        let link = directory.join("link");
        symlink(&target, &link).unwrap();
        assert!(read_private_string(&link, "link", MAX_CREDENTIAL_BYTES).is_err());

        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private_string(&target, "target", MAX_CREDENTIAL_BYTES).is_err());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();

        let hard_link = directory.join("hard-link");
        std::fs::hard_link(&target, &hard_link).unwrap();
        assert!(read_private_string(&target, "target", MAX_CREDENTIAL_BYTES).is_err());
        std::fs::remove_file(hard_link).unwrap();

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_private_string(&target, "target", MAX_CREDENTIAL_BYTES).is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn public_file_allows_read_only_sharing_but_rejects_writes() {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory("public");
        let path = directory.join("bundle.json");
        std::fs::write(&path, b"{}\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_public_bytes(&path, "bundle", 64).unwrap(), b"{}\n");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_public_bytes(&path, "bundle", 64).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_rejects_symlink_and_broad_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = private_directory("directory");
        let created = root.join("created");
        prepare_private_directory(&created, "created directory").unwrap();
        assert_eq!(
            std::fs::metadata(&created).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let broad = root.join("broad");
        std::fs::create_dir(&broad).unwrap();
        std::fs::set_permissions(&broad, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(prepare_private_directory(&broad, "broad directory").is_err());

        let link = root.join("link");
        symlink(&created, &link).unwrap();
        assert!(prepare_private_directory(&link, "linked directory").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
