use crate::gateway::event;
use crate::protocol as p;
use serde_json::json;
use std::sync::Mutex;
use zeroize::Zeroizing;

#[allow(dead_code)]
const EMSG_STORE_USER_STATS2: u32 = 5466;
const EMSG_STORE_USER_STATS_RESPONSE: u32 = 821;

const REGISTRY_CAP: usize = 64;

static COURSE3_ARMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn observe_map_edge(message: &[u8]) {
    let Some(edge) = crate::lobby_member_obs::observe_map_edge(message) else {
        return;
    };
    match edge {
        crate::lobby_member_obs::MapTransition::EnterCourse => {
            COURSE3_ARMED.store(true, std::sync::atomic::Ordering::SeqCst);
            event("stats_guard_course3_armed", json!({"trigger": "enter coop course run"}));
        }
        crate::lobby_member_obs::MapTransition::ExitCourse => {
            COURSE3_ARMED.store(false, std::sync::atomic::Ordering::SeqCst);
            event("stats_guard_course3_disarmed", json!({"trigger": "leave coop course run for mp_coop_start"}));
        }
    }
}

#[derive(Clone)]
struct Stored {
    crc: u64,

    stats: Vec<(u64, u64)>,
}

fn registry() -> &'static Mutex<Vec<Stored>> {
    static REGISTRY: Mutex<Vec<Stored>> = Mutex::new(Vec::new());
    &REGISTRY
}

fn preserve_enabled() -> bool {
    std::env::var_os("P2M_STATS_PRESERVE")
        .map(|v| v != "0")
        .unwrap_or(true)
}

pub fn remember_store(message: &[u8]) {
    let parsed = (|| -> Option<Stored> {
        let (_, _, body) = p::proto(message).ok()?;
        let bf = p::fields(body).ok()?;
        let crc = p::uint(&bf, 4).ok()??;
        let mut stats = Vec::new();
        for f in bf {
            if f.number != 6 || f.wire != 2 {
                continue;
            }
            let sf = p::fields(f.value).ok()?;
            let stat_id = p::uint(&sf, 1).ok()??;
            let stat_value = p::uint(&sf, 2).ok()??;
            stats.push((stat_id, stat_value));
        }
        Some(Stored { crc, stats })
    })();
    let Some(stored) = parsed else {
        event("stats_guard_store_unparsed", json!({"note": "5466 bookkeeping skipped"}));
        return;
    };
    let mut reg = registry().lock().unwrap();
    reg.push(stored);
    let overflow = reg.len().saturating_sub(REGISTRY_CAP);
    if overflow > 0 {
        reg.drain(..overflow);
    }
}

pub fn inspect(message: &[u8]) -> Option<Vec<u8>> {
    if p::id(message).unwrap_or(0) != EMSG_STORE_USER_STATS_RESPONSE {
        return None;
    }
    let (_, header, body) = p::proto(message).ok()?;
    let bf = p::fields(body).ok()?;
    let crc = p::uint(&bf, 3).unwrap_or(None).unwrap_or(0);

    let mut failed: Vec<(u64  , u64  )> = Vec::new();
    for f in &bf {
        if f.number != 4 || f.wire != 2 {
            continue;
        }
        if let Ok(sf) = p::fields(f.value) {
            let stat_id = p::uint(&sf, 1).unwrap_or(None).unwrap_or(0);
            let reverted = p::uint(&sf, 2).unwrap_or(None).unwrap_or(0);
            failed.push((stat_id, reverted));
        }
    }
    if failed.is_empty() {
        return None;
    }

    let stored: Vec<(u64, u64)> = {
        let reg = registry().lock().unwrap();
        reg.iter()
            .rev()
            .find(|s| s.crc == crc)
            .map(|s| s.stats.clone())
            .unwrap_or_default()
    };
    let lookup = |stat_id: u64| -> Option<u64> {
        stored
            .iter()
            .rev()
            .find(|(id, _)| *id == stat_id)
            .map(|(_, v)| *v)
    };

    event(
        "stats_store_validation_failed",
        json!({
            "crc_stats": crc,
            "preserve_mode": preserve_enabled(),
            "failed": failed.iter().map(|(id, rv)| json!({
                "stat_id": id,
                "reverted_stat_value": rv,
                "stored_value": lookup(*id),
            })).collect::<Vec<_>>(),
        }),
    );

    if !preserve_enabled() {
        return None;
    }

    let course3_hit = COURSE3_ARMED.load(std::sync::atomic::Ordering::SeqCst);

    if failed.iter().any(|(id, _)| lookup(*id).is_none()) {
        event(
            "stats_guard_preserve_degraded",
            json!({"crc_stats": crc, "reason": "failed entry without stored value"}),
        );
        return None;
    }

    if course3_hit {
        let mut stripped_body = Vec::with_capacity(body.len());
        for f in bf {
            if f.number == 4 && f.wire == 2 {
                continue;
            }
            stripped_body.extend(f.raw);
        }
        let stripped = Zeroizing::new(p::message(
            EMSG_STORE_USER_STATS_RESPONSE,
            header,
            &stripped_body,
        ));
        event(
            "stats_guard_course3_suppressed",
            json!({
                "crc_stats": crc,
                "stripped_entries": failed.len(),
                "bytes": stripped.len(),
            }),
        );
        return Some(stripped.to_vec());
    }

    let mut new_body = Vec::with_capacity(body.len());
    for f in bf {
        if f.number != 4 || f.wire != 2 {
            new_body.extend(f.raw);
            continue;
        }

        if let Ok(sf) = p::fields(f.value) {
            let stat_id = p::uint(&sf, 1).unwrap_or(None).unwrap_or(0);
            if let Some(value) = lookup(stat_id) {
                let mut sub = Vec::new();
                for inner in sf {
                    if inner.number == 2 {
                        p::vi(2, value, &mut sub);
                    } else {
                        sub.extend(inner.raw);
                    }
                }
                p::bin(4, &sub, &mut new_body);
                continue;
            }
        }
        new_body.extend(f.raw);
    }
    let rewritten = Zeroizing::new(p::message(EMSG_STORE_USER_STATS_RESPONSE, header, &new_body));
    event(
        "stats_guard_preserved",
        json!({
            "crc_stats": crc,
            "rewritten_entries": failed.len(),
            "bytes": rewritten.len(),
        }),
    );
    Some(rewritten.to_vec())}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn with_preserve(on: bool, f: impl FnOnce()) {
        let _g = match ENV_LOCK.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        unsafe {
            if on {
                std::env::set_var("P2M_STATS_PRESERVE", "1");
            } else {
                std::env::set_var("P2M_STATS_PRESERVE", "0");
            }
        }
        f();
        unsafe { std::env::remove_var("P2M_STATS_PRESERVE") };
        COURSE3_ARMED.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    fn frame_5466(crc: u64, stats: &[(u64, u64)]) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(1, 620, &mut body);
        p::vi(4, crc, &mut body);
        for (id, v) in stats {
            let mut sub = Vec::new();
            p::vi(1, *id, &mut sub);
            p::vi(2, *v, &mut sub);
            p::bin(6, &sub, &mut body);
        }
        let mut header = Vec::new();
        p::fixed64(1, 0x0110_0001_0000_0001, &mut header);
        p::message(EMSG_STORE_USER_STATS2, &header, &body)
    }

    fn frame_821(crc: u64, failed: &[(u64, u64)], ok_entries: usize) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(2, 1, &mut body);
        p::vi(3, crc, &mut body);
        for (id, rv) in failed {
            let mut sub = Vec::new();
            p::vi(1, *id, &mut sub);
            p::vi(2, *rv, &mut sub);
            p::bin(4, &sub, &mut body);
        }
        for i in 0..ok_entries {
            let mut sub = Vec::new();
            p::vi(1, 9000u64 + i as u64, &mut sub);
            p::vi(2, 77, &mut sub);
            p::bin(6, &sub, &mut body);
        }
        let mut header = Vec::new();
        p::fixed64(1, 0x0110_0001_0000_0001, &mut header);
        p::message(EMSG_STORE_USER_STATS_RESPONSE, &header, &body)
    }

    fn failed_ids(frame: &[u8]) -> Vec<(u64, u64)> {
        let (_, _, body) = p::proto(frame).unwrap();
        p::fields(body)
            .unwrap()
            .into_iter()
            .filter(|f| f.number == 4)
            .map(|f| {
                let sf = p::fields(f.value).unwrap();
                (
                    p::uint(&sf, 1).unwrap().unwrap(),
                    p::uint(&sf, 2).unwrap().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn healthy_821_passes_through() {
        with_preserve(false, || {
            let frame = frame_821(123, &[], 3);
            assert!(inspect(&frame).is_none());
        });
    }

    #[test]
    fn tier_a_taps_without_touching() {
        with_preserve(false, || {
            remember_store(&frame_5466(55, &[(5057, 1000), (5011, 0)]));
            let frame = frame_821(55, &[(5057, 9), (5011, 0)], 0);

            assert!(inspect(&frame).is_none());
            assert_eq!(failed_ids(&frame), vec![(5057, 9), (5011, 0)]);
        });
    }

    #[test]
    fn preserve_rewrites_reverted_to_stored() {
        with_preserve(true, || {
            remember_store(&frame_5466(77, &[(5057, 1000), (5058, 1526)]));
            let frame = frame_821(77, &[(5057, 0), (5058, 0)], 1);
            let out = inspect(&frame).expect("preserve rewrites");

            assert_eq!(failed_ids(&out), vec![(5057, 1000), (5058, 1526)]);

            let (_, _, body) = p::proto(&out).unwrap();
            assert_eq!(p::uint(&p::fields(body).unwrap(), 3).unwrap(), Some(77));

            assert!(p::fields(body).unwrap().iter().any(|f| f.number == 6));
        });
    }

    #[test]
    fn preserve_partial_validation_only_failed_touched() {
        with_preserve(true, || {
            remember_store(&frame_5466(88, &[(5011, 42)]));

            let frame = frame_821(88, &[(5011, 0)], 1);
            let out = inspect(&frame).expect("partial validation rewritten");
            assert_eq!(failed_ids(&out), vec![(5011, 42)]);
        });
    }

    #[test]
    fn preserve_degrades_without_stored_pair() {
        with_preserve(true, || {

            let frame = frame_821(99, &[(5057, 0)], 0);
            assert!(inspect(&frame).is_none());
        });
    }

    #[test]
    fn registry_caps_and_latest_crc_wins() {
        with_preserve(true, || {
            for i in 0..(REGISTRY_CAP + 10) {
                remember_store(&frame_5466(i as u64, &[(5057, i as u64)]));
            }
            let reg = registry().lock().unwrap();
            assert_eq!(reg.len(), REGISTRY_CAP);
            assert_eq!(reg.last().unwrap().crc, (REGISTRY_CAP + 9) as u64);
            drop(reg);
        });
    }

    fn course3_store(crc: u64) -> Vec<u8> {
        frame_5466(
            crc,
            &[
                (5200, 9929),
                (5201, 455),
                (5202, 2561),
                (5003, 1_728_053_248),
            ],
        )
    }

    #[test]
    fn course3_suppression_strips_failed_entries() {
        with_preserve(true, || {
            COURSE3_ARMED.store(false, std::sync::atomic::Ordering::SeqCst);
            remember_store(&course3_store(111));
            COURSE3_ARMED.store(true, std::sync::atomic::Ordering::SeqCst);
            let frame = frame_821(111, &[(5200, 0), (5201, 0), (5202, 0), (5003, 0)], 0);
            let out = inspect(&frame).expect("course-3 suppression rewrites");
            assert_eq!(failed_ids(&out), vec![]);
            let (_, _, body) = p::proto(&out).unwrap();
            assert_eq!(p::uint(&p::fields(body).unwrap(), 3).unwrap(), Some(111));
            assert!(COURSE3_ARMED.load(std::sync::atomic::Ordering::SeqCst));
            let again = frame_821(111, &[(5200, 0)], 0);
            let out2 = inspect(&again).expect("still stripped inside episode");
            assert_eq!(failed_ids(&out2), vec![]);
            COURSE3_ARMED.store(false, std::sync::atomic::Ordering::SeqCst);
            let after = frame_821(111, &[(5200, 0)], 0);
            let out3 = inspect(&after).expect("global preserve restored after exit");
            assert_eq!(failed_ids(&out3), vec![(5200, 9929)]);
        });
    }

    #[test]
    fn course3_armed_flag_does_not_leak_to_unrelated_821() {
        with_preserve(true, || {
            COURSE3_ARMED.store(false, std::sync::atomic::Ordering::SeqCst);
            remember_store(&course3_store(222));
            COURSE3_ARMED.store(true, std::sync::atomic::Ordering::SeqCst);
            let frame = frame_821(333, &[(5057, 0)], 0);
            assert!(inspect(&frame).is_none());
        });
    }

    #[test]
    fn course3_stat_ids_alone_no_longer_arm() {
        with_preserve(true, || {
            COURSE3_ARMED.store(false, std::sync::atomic::Ordering::SeqCst);
            remember_store(&course3_store(444));
            assert!(!COURSE3_ARMED.load(std::sync::atomic::Ordering::SeqCst));
            let frame = frame_821(444, &[(5200, 0)], 0);
            let out = inspect(&frame).expect("plain preserve path applies");
            assert_eq!(failed_ids(&out), vec![(5200, 9929)]);
        });
    }
}
