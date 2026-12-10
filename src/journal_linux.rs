use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub struct JournalStore {
    dir: PathBuf,
}

impl JournalStore {

    fn validated(dir: PathBuf) -> io::Result<Self> {
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let meta = fs::metadata(&dir)?;
        let euid = unsafe { libc::geteuid() };
        if !meta.is_dir()
            || meta.permissions().mode() & 0o777 != 0o700
            || meta.uid() != euid
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Journal directory has incorrect permissions",
            ));
        }
        Ok(Self { dir })
    }

    pub fn open() -> io::Result<Self> {
        Self::validated(PathBuf::from("/var/lib/p2-middleware"))
    }

    pub fn open_in(dir: &Path) -> io::Result<Self> {
        if dir.as_os_str().is_empty() {
            return Err(io::Error::other("journal directory must not be empty"));
        }
        Self::validated(dir.to_path_buf())
    }

    pub(crate) fn native_path(&self) -> PathBuf {
        self.dir.join("native-gateway.json")
    }

    pub(crate) fn lock(&self) -> io::Result<JournalLock> {
        let path = self.dir.join("owner.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        match file.try_lock() {
            Ok(()) => Ok(JournalLock { file }),
            Err(TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another process holds the journal lock",
            )),
            Err(TryLockError::Error(err)) => Err(err),
        }
    }
}

pub(crate) struct JournalLock {
    file: File,
}

impl Drop for JournalLock {
    fn drop(&mut self) {

        let _ = self.file.unlock();
    }
}

pub fn atomic_replace(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to atomically replace {}: {}", to.display(), e),
        )
    })
}
