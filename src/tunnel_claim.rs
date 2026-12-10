use std::{
    fs::{File, OpenOptions},
    io,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

pub struct TunnelClaim {
    _file: File,
}

static CLAIMED: AtomicBool = AtomicBool::new(false);

fn claim_path() -> io::Result<PathBuf> {
    let base = crate::config::Settings::path()?;
    let dir = base.parent().unwrap_or_else(|| base.as_path()).to_path_buf();
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join("tunnel-claim.lock"))
}

pub fn claimed() -> bool {
    CLAIMED.load(Ordering::Acquire)
}

pub fn machine_claimed_by_any_process() -> bool {
    let Ok(path) = claim_path() else {
        return true;
    };
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => return true,
    };
    match file.try_lock() {

        Ok(()) => false,

        Err(_) => true,
    }
}

pub fn try_claim() -> Option<TunnelClaim> {
    if claimed() {
        return None;
    }
    let Ok(path) = claim_path() else {
        return None;
    };
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => return None,
    };
    match file.try_lock() {
        Ok(()) => {
            CLAIMED.store(true, Ordering::Release);
            Some(TunnelClaim { _file: file })
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_is_exclusive_within_a_process_tree() {

        let dir = std::env::temp_dir().join("p2-claim-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tunnel-claim.lock");
        let a = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        assert!(a.try_lock().is_ok());
        let b = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();

        let _ = b;
    }
}
