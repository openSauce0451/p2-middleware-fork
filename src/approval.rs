use p2_bridge_core::{auth, gateway::Authorization};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
};

pub enum ApprovalEvent {
    Challenge(String),
    Complete(Result<Authorization, &'static str>),
}
pub struct PendingApproval {
    cancelled: Arc<AtomicBool>,
    pub events: Receiver<ApprovalEvent>,
}
impl PendingApproval {
    pub fn start() -> Self {
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let (tx, events) = mpsc::channel();
        thread::spawn(move || {
            let result = perform(&flag, &tx);
            let result = if flag.load(Ordering::Acquire) {
                Err("Approval cancelled.")
            } else {
                result
            };
            let _ = tx.send(ApprovalEvent::Complete(result));
        });
        Self { cancelled, events }
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}
impl Drop for PendingApproval {
    fn drop(&mut self) {
        self.cancel();
    }
}
fn perform(flag: &AtomicBool, tx: &Sender<ApprovalEvent>) -> Result<Authorization, &'static str> {
    eprintln!("[steam-login] stage 1: fetching the Steam server directory (ladder: live → override → seeds)…");
    let endpoints = auth::directory().map_err(|e| {
        eprintln!("[steam-login] stage 1 FAILED: all discovery rungs failed ({e:?}); \
set P2M_CM_OVERRIDE=\"ip:port\" from a working machine's stage-2 log.");
        "Could not reach the Steam server directory. Check your connection and retry."
    })?;
    if flag.load(Ordering::Acquire) {
        eprintln!("[steam-login] cancelled before CM selection.");
        return Err("Approval cancelled.");
    }
    const MAX_CM_ATTEMPTS: usize = 4;
    if endpoints.is_empty() {
        eprintln!("[steam-login] stage 2 FAILED: empty endpoint list.");
        return Err("Steam returned no usable server.");
    }
    eprintln!(
        "[steam-login] stage 2: directory ok ({} servers) — trying up to {} CM(s): {}",
              endpoints.len(),
              MAX_CM_ATTEMPTS.min(endpoints.len()),
              endpoints.iter().take(MAX_CM_ATTEMPTS).map(|a| a.to_string()).collect::<Vec<_>>().join(", ")
    );
    let mut result: Result<Authorization, io::Error> = Err(io::Error::other("no CM attempted"));
    for (index, cm) in endpoints.iter().take(MAX_CM_ATTEMPTS).enumerate() {
        let cm = *cm;
        eprintln!("[steam-login] stage 2: attempt {} — polling CM {cm}", index + 1);
        result = auth::authorize_interactive(cm, &|| flag.load(Ordering::Acquire), |url| {
            eprintln!("[steam-login] stage 3: QR challenge issued (poll for approval…)");
            tx.send(ApprovalEvent::Challenge(url.to_owned()))
            .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "window_closed"))
        });
        match &result {
            Ok(_) => {
                eprintln!("[steam-login] stage 4: approved — credential received (CM {cm}).");
                break;
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::Interrupted {
                    eprintln!("[steam-login] stage 4: cancelled during CM {cm}.");
                    break;
                }
                eprintln!(
                    "[steam-login] stage 4 FAILED against CM {cm}: {e:?}{}",
                    if index + 1 < MAX_CM_ATTEMPTS.min(endpoints.len()) {
                        " — trying next CM."
                    } else {
                        " — no CMs left to try."
                    }
                );
            }
        }
    }
    result.map_err(|e| {
        if e.kind() == io::ErrorKind::Interrupted {
            "Approval cancelled."
        } else {
            "Steam approval failed or expired. Request a new QR code."
        }
    })
}
