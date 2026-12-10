use p2_middleware::{
    control::{self, Command, Lines},
    session,
};
use std::{io, process::ExitCode, time::Duration};

#[cfg(windows)]
use p2_middleware::native_gateway::NativeHost;
#[cfg(windows)]
use p2_middleware::windows_host::{elevated, JournalStore};
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;

#[cfg(not(windows))]
use p2_middleware::{
    elevation_linux::elevated, journal_linux::JournalStore, network_linux::NativeHost,
};
#[cfg(not(windows))]
use tokio::net::UnixStream;

#[cfg(windows)]
type Channel = NamedPipeClient;
#[cfg(not(windows))]
type Channel = UnixStream;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let mut journal: Option<std::path::PathBuf> = None;

    let mut store_slot: Option<u8> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--journal" {
            journal = iter.next().map(std::path::PathBuf::from);
        } else if arg == "--store-slot" {
            store_slot = iter.next().and_then(|v| v.parse::<u8>().ok());
        } else {
            rest.push(arg);
        }
    }
    if rest.len() != 4 || rest[0] != "--pipe" || rest[2] != "--parent" {
        eprintln!("usage: p2-route --pipe <name> --parent <pid> [--journal <dir>] [--store-slot <n>]");
        return ExitCode::FAILURE;
    }
    let parent: u32 = rest[3].parse().unwrap_or(0);
    match run(&rest[1], parent, journal, store_slot) {
        Ok(true) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn run(
    name: &str,
    parent: u32,
    journal: Option<std::path::PathBuf>,
    store_slot: Option<u8>,
) -> io::Result<bool> {
    let runtime = control::runtime()?;
    runtime.block_on(async {

        let mut stream = control::client(name, parent)?;
        let result = serve(&mut stream, journal, store_slot).await;
        if let Err(reason) = result {

            let _ = control::send(&mut stream, &serde_json::json!({"event": reason})).await;
        }
        Ok(result.is_ok())
    })
}

#[allow(unused_variables)]
async fn serve(
    stream: &mut Channel,
    journal: Option<std::path::PathBuf>,
    store_slot: Option<u8>,
) -> Result<(), &'static str> {
    let mut lines = Lines::default();
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next(stream))
        .await
        .map_err(|_| "request_timeout")?
        .map_err(|_| "invalid_request")?
        .ok_or("request_cancelled")?;

    let command: Command = serde_json::from_slice(&line).map_err(|_| "invalid_request")?;
    if !matches!(command, Command::Session) {
        return Err("invalid_request");
    }
    if !elevated() {
        return Err("administrator_required");
    }

    #[cfg(not(windows))]
    let mut host = {
        let store = match journal {
            Some(dir) => JournalStore::open_in(&dir),
            None => JournalStore::open(),
        }
        .map_err(|_| "store_unavailable")?;
        NativeHost::new(store).map_err(|_| "store_unavailable")?
    };
    #[cfg(windows)]
    let mut host = {

        let mut store = JournalStore::open().map_err(|_| "store_unavailable")?;
        if let Some(slot) = store_slot {
            store = match JournalStore::open_slotted(slot) {
                Ok(s) => s,
                Err(_) => return Err("store_unavailable"),
            };
        }
        NativeHost::new(store).map_err(|_| "store_unavailable")?
    };

    let result = session::run(stream, lines, &mut host).await;
    result
}
