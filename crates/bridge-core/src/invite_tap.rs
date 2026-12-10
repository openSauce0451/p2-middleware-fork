use crate::protocol as p;
use serde_json::{json, Value};

pub const WATCHED: [u32; 10] = [6603, 6604, 6605, 6606, 6611, 6612, 6619, 6620, 6621, 718];

pub fn watched(id: u32) -> bool {
    WATCHED.contains(&id)
}

fn fixed64(fields: &[p::Field<'_>], n: u32) -> Option<u64> {
    let f = fields.iter().find(|f| f.number == n && f.wire == 1)?;
    let bytes: [u8; 8] = f.value.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn varint(fields: &[p::Field<'_>], n: u32) -> Option<u64> {
    let f = fields.iter().find(|f| f.number == n && f.wire == 0)?;
    let mut off = 0usize;
    p::varint(f.value, &mut off).ok()
}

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
            6605 => json!({
                "kind": "leave_lobby",

                "field1_varint": varint(&fields, 1),
                "steam_id_lobby": fixed64(&fields, 2)?,
            }),
            6606 => json!({
                "kind": "leave_lobby_response",
                "field1_varint": varint(&fields, 1),
                "steam_id_lobby": fixed64(&fields, 2)?,
                "eresult": varint(&fields, 3),
            }),
            6611 => json!({
                "kind": "get_lobby_data",
                "app_id": app_id,
                "steam_id_lobby": fixed64(&fields, 2)?,
            }),
            6612 => {

                let members = fields
                    .iter()
                    .filter(|f| f.number == 3 && f.wire == 2)
                    .count() as u64;
                json!({
                    "kind": "lobby_data_push",
                    "app_id": app_id,
                    "steam_id_lobby": fixed64(&fields, 2)?,
                    "steam_id_owner": fixed64(&fields, 7),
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

    let kind = decode.get("kind").cloned().unwrap_or(Value::Null);
    let is_game_invite = matches!(
        decode.get("kind").and_then(|k| k.as_str()),
        Some("invite_to_lobby") | Some("join_lobby_request")
    );
    Some(json!({
        "emsg": id,
        "bytes": message.len(),
        "kind": kind,
        "is_game_invite": is_game_invite,
        "summary": decode,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(emsg: u32, app_id: u64, lobby: u64, invited: u64) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(1, app_id, &mut body);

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
        assert!(!watched(6607));
        assert!(!watched(800));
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
    fn game_invite_marker_is_true_for_6621_and_6603() {
        let msg = build(6621, 620, 7, 42);
        let v = summarize(6621, &msg).unwrap();
        assert_eq!(v["is_game_invite"], true);
        assert_eq!(v["kind"], "invite_to_lobby");

        let msg = build(6603, 620, 7, 42);
        let v = summarize(6603, &msg).unwrap();
        assert_eq!(v["is_game_invite"], true);
    }

    #[test]
    fn game_invite_marker_is_false_for_routine_traffic() {
        let msg = build(6605, 620, 7, 42);
        let v = summarize(6605, &msg).unwrap();
        assert_eq!(v["is_game_invite"], false);
        assert_eq!(v["kind"], "leave_lobby");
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

        let garbage = vec![0u8; 12];
        let v = summarize(6621, &garbage).unwrap();
        assert_eq!(v["summary"]["kind"], "unavailable");
    }

    #[test]
    fn unwatched_emsg_returns_none() {
        assert!(summarize(5434, &[0u8; 8]).is_none());
    }
}
