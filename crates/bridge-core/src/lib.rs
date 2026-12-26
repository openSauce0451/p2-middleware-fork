#[cfg(feature = "web-auth")]
pub mod auth;
pub mod channel;
pub mod gateway;
pub mod udp_relay;
pub mod ps3_tunnel;
pub mod legacy_cm;
pub mod peer_registry;
pub mod lobby_advertisement;
pub mod lobby_member_obs;
pub mod lobby_gameserver;
pub mod candidate_filter;
pub mod gameserver_proxy;
pub mod invite_tap;
pub mod invite_pairing;
pub mod lobby_diagnostics;
pub mod pairing;
pub mod rendezvous;
pub mod steam_chat;
pub mod steam_ws;
pub mod protocol;
pub mod stats_guard;
pub mod stun;

pub mod sync_engine;

pub use sync_engine::sync_core;

pub fn bad(reason: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, reason)
}

pub const BUILD_REVISION: &str = "v0.4.0";

pub fn build_identity_string() -> String {
    format!(
        "{} ({})",
        BUILD_REVISION,
        if cfg!(debug_assertions) { "debug" } else { "release" }
    )
}

#[cfg(target_os = "linux")]
pub mod catch_all;

#[cfg(target_os = "windows")]
pub mod win_catch_all;
