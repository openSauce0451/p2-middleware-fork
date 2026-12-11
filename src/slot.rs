use std::{
    fs::{File, OpenOptions},
    io,
    path::PathBuf,
    sync::OnceLock,
};

pub const MAX_SLOTS: u8 = 15;

pub struct SlotGuard {
    _file: File,
    slot: u8,
}

impl SlotGuard {
    pub fn slot(&self) -> u8 {
        self.slot
    }
}

static SLOT: OnceLock<u8> = OnceLock::new();

pub fn current() -> u8 {
    *SLOT.get().unwrap_or(&0)
}

fn slot_dir() -> io::Result<PathBuf> {
    let base = crate::config::Settings::path()?;
    let dir = base.parent().unwrap_or_else(|| base.as_path()).to_path_buf();
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn try_slot(dir: &PathBuf, n: u8) -> io::Result<Option<File>> {
    let path = dir.join(format!("instance-{n}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),

        Err(_) => Ok(None),
    }
}

pub fn acquire() -> Option<SlotGuard> {
    let dir = match slot_dir() {
        Ok(d) => d,
        Err(_) => return None,
    };
    for n in 0..=MAX_SLOTS {
        if let Ok(Some(file)) = try_slot(&dir, n) {
            let _ = SLOT.set(n);
            apply_plumbing(n);
            return Some(SlotGuard { _file: file, slot: n });
        }
    }

    None
}

fn apply_plumbing(slot: u8) {

    if std::env::var_os("P2_PEER_REGISTRY").is_none() {
        if let Ok(default) = crate::config::Settings::path() {
            if let Some(dir) = default.parent() {
                let path = dir.join("peer-registry");

                unsafe { std::env::set_var("P2_PEER_REGISTRY", path) };
            }
        }
    }

    if std::env::var_os("P2_SYNC_JOURNAL").is_none() {
        if let Ok(default) = crate::config::Settings::path() {
            if let Some(dir) = default.parent() {
                let path = dir.join(format!("sync-journal-{slot}"));

                unsafe { std::env::set_var("P2_SYNC_JOURNAL", path) };
            }
        }
    }

    if std::env::var_os("P2_SYNC_STAMP_LEDGER").is_none() {
        if let Ok(default) = crate::config::Settings::path() {
            if let Some(dir) = default.parent() {
                let path = dir.join(format!("stamp-ledger-{slot}"));

                unsafe { std::env::set_var("P2_SYNC_STAMP_LEDGER", path) };
            }
        }
    }
    if slot == 0 {
        return;
    }

    if std::env::var_os("P2_MIDDLEWARE_SETTINGS").is_none() {
        if let Ok(default) = crate::config::Settings::path() {
            if let Some(dir) = default.parent() {
                let path = dir.join(format!("settings-{slot}.toml"));

                unsafe { std::env::set_var("P2_MIDDLEWARE_SETTINGS", path) };
            }
        }
    }

    #[cfg(target_os = "linux")]
    if std::env::var_os("P2_ROUTE_JOURNAL").is_none() {
        let dir = format!("/var/lib/p2-middleware-{slot}");

        unsafe { std::env::set_var("P2_ROUTE_JOURNAL", dir) };
    }

    unsafe { std::env::set_var("P2_INSTANCE_SLOT", slot.to_string()) };

    if std::env::var_os("P2_UFS_PORT").is_none() {
        unsafe { std::env::set_var("P2_UFS_PORT", (27056 + slot as u16).to_string()) };
    }
    if std::env::var_os("P2_HTTP_INTAKE_PORT").is_none() {
        unsafe { std::env::set_var("P2_HTTP_INTAKE_PORT", (27080 + slot as u16).to_string()) };
    }

    #[cfg(windows)]
    if std::env::var_os("P2_WINDOWS_STORE_SLOT").is_none() {

        unsafe { std::env::set_var("P2_WINDOWS_STORE_SLOT", slot.to_string()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_exclusive() {
        let dir = std::env::temp_dir().join("p2-slot-test");
        std::fs::create_dir_all(&dir).unwrap();
        let a = try_slot(&dir, 99).unwrap().unwrap();
        assert!(try_slot(&dir, 99).unwrap().is_none());
        drop(a);
        assert!(try_slot(&dir, 99).unwrap().is_some());
    }
}
