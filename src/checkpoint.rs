//! Internal consistency of local recorded evidence, not chain authentication.
use crate::{READER, Result, State, address, hash};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn ensure(ok: bool, message: &str) -> Result<()> {
    if !ok {
        return Err(message.into());
    }
    Ok(())
}

pub fn inspect(state: &State, requested: &str, age_limit: Option<(u64, u64)>) -> Result<Value> {
    let requested = address(requested)?;
    ensure(
        state.version == 1 && state.address == requested,
        "checkpoint version/address mismatch",
    )?;
    let timestamp = state
        .observed_at
        .filter(|&t| t <= u32::MAX as u64)
        .ok_or("missing or invalid checkpoint time")?;
    ensure(
        state.seen.len() <= 10000 && state.callbacks.len() <= 1000,
        "checkpoint exceeds retention limits",
    )?;
    let report = state
        .last_report
        .as_ref()
        .ok_or("missing checkpoint report")?;
    ensure(
        report["format"] == "avm-wallet-monitor/v1"
            && report["address"] == requested
            && report["observed_at"] == timestamp
            && report["window"]["to"] == timestamp,
        "checkpoint report identity or time differs",
    )?;
    let from = report["window"]["from"]
        .as_u64()
        .ok_or("invalid checkpoint window")?;
    ensure(
        from <= timestamp && timestamp - from <= 30 * 86400,
        "invalid checkpoint window",
    )?;
    ensure(
        state.seen.values().all(|&t| from <= t && t <= timestamp),
        "retained event outside recorded window",
    )?;
    ensure(
        report["account"]["account_id"] == requested.split_once(':').unwrap().1
            && report["account"]["data_hash_verified"] == true,
        "invalid recorded account identity or hash-check flag",
    )?;
    ensure(
        report["account"]["balances"] == json!(state.balances),
        "checkpoint balances differ from report",
    )?;
    for (currency, balance) in &state.balances {
        ensure(
            currency
                .parse::<u32>()
                .is_ok_and(|id| id.to_string() == *currency)
                && balance
                    .parse::<u128>()
                    .is_ok_and(|n| n.to_string() == *balance),
            "invalid recorded currency ID or amount",
        )?;
    }
    let source = report["source"]["mode"]
        .as_str()
        .ok_or("missing checkpoint source mode")?;
    ensure(
        (source == "offline_snapshot" && report["source"]["reader"].is_null())
            || (source == "live_shellnet" && report["source"]["reader"] == READER),
        "checkpoint source mode and reader differ",
    )?;

    let tracked = report["tracked_callbacks"]
        .as_array()
        .ok_or("invalid recorded callback list")?;
    ensure(tracked.len() <= 1000, "too many recorded callbacks")?;
    let mut used = BTreeSet::new();
    let mut checks = BTreeMap::<&str, usize>::new();
    for row in tracked {
        let cause = row["cause_msg_hash"]
            .as_str()
            .ok_or("missing recorded callback cause hash")?;
        ensure(
            hash(cause)? == cause && used.insert(cause),
            "invalid or repeated recorded callback cause hash",
        )?;
        let status = row["status"]
            .as_str()
            .ok_or("missing recorded callback status")?;
        match (status, state.callbacks.get(cause)) {
            ("callback_not_observed", None) => ensure(
                row.get("callback").is_none(),
                "unexpected recorded callback data",
            )?,
            ("callback_success_observed" | "callback_failure_observed", Some(callback)) => {
                let code = callback["status_code"]
                    .as_u64()
                    .ok_or("invalid recorded callback status code")?;
                let time = callback["time"]
                    .as_u64()
                    .ok_or("invalid recorded callback time")?;
                ensure(
                    callback["cause_msg_hash"] == cause
                        && time <= timestamp
                        && (code == 0) == (status == "callback_success_observed")
                        && row["callback"] == *callback,
                    "recorded callback differs from checkpoint",
                )?;
            }
            _ => {
                return Err(
                    "unsupported recorded callback status or checkpoint disagreement".into(),
                );
            }
        }
        *checks.entry(status).or_default() += 1;
    }
    ensure(
        state
            .callbacks
            .keys()
            .all(|cause| used.contains(cause.as_str())),
        "untracked retained callback",
    )?;
    let alerts = report["alerts"]
        .as_array()
        .ok_or("invalid recorded alerts")?;
    ensure(alerts.len() <= 1003, "too many recorded alerts")?;
    let mut kinds = BTreeMap::<&str, usize>::new();
    for alert in alerts {
        let kind = alert["kind"]
            .as_str()
            .ok_or("invalid recorded alert kind")?;
        ensure(
            matches!(
                kind,
                "low_shell"
                    | "account_not_active"
                    | "observation_gap"
                    | "callback_execution_failed"
                    | "callback_unconfirmed"
            ),
            "unsupported recorded alert kind",
        )?;
        *kinds.entry(kind).or_default() += 1;
    }
    let age = age_limit
        .map(|(reference, maximum)| {
            ensure(maximum > 0, "maximum checkpoint age must be positive")?;
            let elapsed = reference
                .checked_sub(timestamp)
                .ok_or("reference time predates checkpoint")?;
            Ok::<_, String>(
                json!({"reference_unix":reference,"observed_age_seconds":elapsed,
                                "maximum_age_seconds":maximum,"stale":elapsed > maximum}),
            )
        })
        .transpose()?;
    Ok(json!({
        "format":"avm-wallet-monitor/checkpoint-inspection-v1",
        "address":requested, "observed_at":timestamp, "recorded_source_mode":source,
        "recorded_shell_raw":state.balances.get("2").map(String::as_str).unwrap_or("0"),
        "recorded_callback_status_counts":checks, "retained_event_count":state.seen.len(),
        "recorded_alert_count":alerts.len(), "recorded_alert_kinds":kinds, "age_check":age,
        "scope":"read_only_checkpoint_consistency_no_network_no_recomputed_alerts_no_provenance_or_finality"
    }))
}

/// Compare internally consistent snapshots, not the current network or a transaction history.
pub fn compare(before: &State, after: &State, requested: &str) -> Result<Value> {
    let a = inspect(before, requested, None)?;
    let b = inspect(after, requested, None)?;
    let a_time = a["observed_at"].as_u64().unwrap();
    let b_time = b["observed_at"].as_u64().unwrap();
    ensure(
        a_time < b_time,
        "previous checkpoint must be strictly older",
    )?;
    ensure(
        a["recorded_source_mode"] == b["recorded_source_mode"],
        "checkpoint source modes differ",
    )?;
    let ids: BTreeSet<_> = before
        .balances
        .keys()
        .chain(after.balances.keys())
        .collect();
    let balances: Vec<_> = ids
        .iter()
        .filter_map(|&id| {
            let old = before.balances.get(id);
            let new = after.balances.get(id);
            if old == new {
                return None;
            }
            let old_amount: u128 = old.map(|s| s.parse().unwrap()).unwrap_or_default();
            let new_amount: u128 = new.map(|s| s.parse().unwrap()).unwrap_or_default();
            // Keep currency absence distinct from an explicitly recorded zero.
            let delta = if new.is_none() || old.is_none() {
                None
            } else if new_amount < old_amount {
                Some(format!("-{}", old_amount - new_amount))
            } else {
                Some((new_amount - old_amount).to_string())
            };
            Some(json!({"currency_id":id,"before_raw":old,"after_raw":new,"delta_raw":delta}))
        })
        .collect();
    fn tracked(state: &State) -> BTreeMap<&str, &str> {
        state.last_report.as_ref().unwrap()["tracked_callbacks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["cause_msg_hash"].as_str().unwrap(),
                    row["status"].as_str().unwrap(),
                )
            })
            .collect()
    }
    let old = tracked(before);
    let new = tracked(after);
    let causes: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let callbacks: Vec<_> = causes
        .iter()
        .filter_map(|&cause| {
            let a = old.get(cause);
            let b = new.get(cause);
            (a != b).then(|| json!({"cause_msg_hash":cause,"before":a,"after":b}))
        })
        .collect();
    Ok(json!({
        "format":"avm-wallet-monitor/checkpoint-comparison-v1",
        "previous_observed_at":a_time, "current_observed_at":b_time,
        "elapsed_seconds":b_time-a_time,
        "balance_changes":balances, "tracked_status_changes":callbacks,
        "previous_alert_kinds":a["recorded_alert_kinds"], "current_alert_kinds":b["recorded_alert_kinds"],
        "scope":"read_only_recorded_observations_no_network_no_causal_or_finality_proof"
    }))
}
