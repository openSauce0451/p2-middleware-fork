//! Passive invite-observation tap (Phase 0 of invite-driven pairing).
//!
//! PURPOSE: identify exactly which EMsg the PS3's in-game "invite friend"
//! and "invite accepted" events ride on, with full hex dumps, so the
//! automatic SPAKE2 trigger can be wired against observed reality rather
//! than assumption. PURE OBSERVATION: no byte of console traffic is ever
//! altered, withheld, or synthesized by this module.
//!
//! CANDIDATE SET (researched 2026-12-04, from the LOCAL SteamKit checkout):
//!   6621 ClientMMSInviteToLobby   — primary invite candidate
//!        body CMsgClientMMSInviteToLobby { app_id=1 (u32),
//!        steam_id_lobby=2 (fixed64), steam_id_user_invited=3 (fixed64) }
//!   6619 ClientMMSUserJoinedLobby — primary accept candidate
//!        body { app_id=1, steam_id_lobby=2 (fixed64),
//!        steam_id_user=3 (fixed64), persona_name=4 (string) }
//!   6620 ClientMMSUserLeftLobby    — teardown counterpart
//!   6603 ClientMMSJoinLobby       — console actually joining (joiner leg)
//!        body { app_id=1, steam_id_lobby=2 (fixed64), persona_name=3,
//!        network_ping_location=4, cell_id=5 }
//!   6604 ClientMMSJoinLobbyResponse — join result (members list)
//!   6611 ClientMMSGetLobbyData     — metadata request
//!   6612 ClientMMSLobbyData       — the member-metadata push (peer
//!        addresses!) — CMsgClientMMSLobbyData { app_id=1,
//!        steam_id_lobby=2 (fixed64), members=3 (repeated Member
//!        { steam_id=1 fixed64, persona_name=2, metadata_kv=3, metadata=4 }) }
//!   6605/6606 ClientMMSLeaveLobby{,Response} — context completeness
//!   718  ClientFriendMsg           — only in case the overlay's invite
//!        button rides the friend-message family instead (unlikely; cheap)
//! EMsg ids: SteamKit Resources/SteamLanguage/emsg.steamd (MMSBase 6600).
//! Field shapes: SteamKit2/Base/Generated/SteamMsgClientServerMMS.cs.
//!
//! PRIVACY: hex dumps carry lobby/member data (SteamIDs, names, possibly
//! network addresses). They go to stderr like every other diagnostic
//! event, never to a persisted log file. The tap is temporary scaffolding
//! for Phase 0; remove or gate it once the trigger grammar is confirmed.

use crate::protocol as p;
use serde_json::{json, Value};

/// EMsg ids this tap cares about (see module header for provenance).
pub const WATCHED: [u32; 10] = [6603, 6604, 6605, 6606, 6611, 6612, 6619, 6620, 6621, 718];

/// True when the message's EMsg is in the watched candidate set.
pub fn watched(id: u32) -> bool {
    WATCHED.contains(&id)
}

/// Fixed64 field extractor (steamids are fixed64 = wire type 1). Returns
/// None when the field is absent, wrong-wired, or too short.
fn fixed64(fields: &[p::Field<'_>], n: u32) -> Option<u64> {
    let f = fields.iter().find(|f| f.number == n && f.wire == 1)?;
    let bytes: [u8; 8] = f.value.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Varint field extractor (app_id etc.).
fn varint(fields: &[p::Field<'_>], n: u32) -> Option<u64> {
    let f = fields.iter().find(|f| f.number == n && f.wire == 0)?;
    let mut off = 0usize;
    p::varint(f.value, &mut off).ok()
}

/// One watched message -> a diagnostic Value (decoded summary) or None if
/// the body defies parsing. NEVER fails the relay: worst case the audit
/// says status:"unavailable".
pub fn summarize(id: u32, message: &[u8]) -> Option<Value> {
    if !watched(id) {
        return None;
    }
    let decode = (|| -> Option<Value> {
        let (_id, _h, body) = p::proto(message).ok()?;
        let fields = p::fields(body).ok()?;
        let app_id = varint(&fields, 1)?;
        let summary = match id {
            6621 => json!({
                "kind": "invite_to_lobby",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
                "steam_id_user_invited": fixed64(&fields, 3)?,
            }),
            6619 => json!({
                "kind": "user_joined_lobby",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
                "steam_id_user": fixed64(&fields, 3)?,
            }),
            6620 => json!({
                "kind": "user_left_lobby",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
                "steam_id_user": fixed64(&fields, 3)?,
            }),
            6603 => json!({
                "kind": "join_lobby_request",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
            }),
            6604 => json!({
                "kind": "join_lobby_response",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
            }),
            6611 => json!({
                "kind": "get_lobby_data",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
            }),
            6612 => {
                // Count members; DO NOT print their metadata (identities +
                // possibly network addresses — the hex dump below carries
                // the evidence for offline analysis, the summary stays lean).
                let members = fields
                    .iter()
                    .filter(|f| f.number == 3 && f.wire == 2)
                    .count() as u64;
                json!({
                    "kind": "lobby_data_push",
                    "app_id": app_id,
                    "steam_id_lobby": fixed64(&fields, 2)?,
                    "member_count": members,
                })
            }
            718 => json!({
                "kind": "friend_msg",
                "note": "overlay-path candidate; body not decoded",
            }),
            _ => return None,
        };
        Some(summary)
    })()
    .unwrap_or_else(|| json!({"kind":"unavailable","reason":"parse_failed"}));
    Some(json!({
        "emsg": id,
        "bytes": message.len(),
        "summary": decode,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a protobuf message via the crate's own encoder, mirroring the
    /// CM's serialization: fixed64 = wire type 1 (8 raw LE bytes).
    fn build(emsg: u32, app_id: u64, lobby: u64, invited: u64) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(1, app_id, &mut body);
        // fixed64: field<<3 | 1, then 8 LE bytes
        body.push(2 << 3 | 1);
        body.extend_from_slice(&lobby.to_le_bytes());
        body.push(3 << 3 | 1);
        body.extend_from_slice(&invited.to_le_bytes());
        p::message(emsg, &[], &body)
    }

    #[test]
    fn watched_set_matches_candidate_enums() {
        for id in [6603, 6604, 6605, 6606, 6611, 6612, 6619, 6620, 6621, 718] {
            assert!(watched(id));
        }
        assert!(!watched(6607)); // regular lobby search, not an invite path
        assert!(!watched(800)); // chat invite — ruled out
    }

    #[test]
    fn invite_decodes_three_fields() {
        let msg = build(6621, 620, 0x0110_0001_0000_00AA, 0x0110_0001_0000_00BB);
        let v = summarize(6621, &msg).unwrap();
        let s = &v["summary"];
        assert_eq!(s["kind"], "invite_to_lobby");
        assert_eq!(s["app_id"], 620);
        assert_eq!(s["steam_id_lobby"], 0x0110_0001_0000_00AA_u64);
        assert_eq!(s["steam_id_user_invited"], 0x0110_0001_0000_00BB_u64);
    }

    #[test]
    fn joined_decodes_user() {
        let msg = build(6619, 620, 7, 42);
        let v = summarize(6619, &msg).unwrap();
        assert_eq!(v["summary"]["kind"], "user_joined_lobby");
        assert_eq!(v["summary"]["steam_id_user"], 42);
    }

    #[test]
    fn malformed_body_is_unavailable_never_panic() {
        // 6621 with a truncated body: proto() or fields() fails -> the
        // unwrap_or_else arm must produce status unavailable.
        let garbage = vec![0u8; 12];
        let v = summarize(6621, &garbage).unwrap();
        assert_eq!(v["summary"]["kind"], "unavailable");
    }

    #[test]
    fn unwatched_emsg_returns_none() {
        assert!(summarize(5434, &[0u8; 8]).is_none());
    }
}
