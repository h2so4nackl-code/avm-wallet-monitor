#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
pub const READER: &str = "https://shellnet.ackinacki.org";
pub mod checkpoint;
pub const MAX_BYTES: u64 = 16 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, String>;
pub fn hash(s: &str) -> Result<String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a 32-byte hexadecimal hash".into());
    }
    Ok(s.to_ascii_lowercase())
}
pub fn address(s: &str) -> Result<String> {
    let (d, a) = s.split_once(':').ok_or("expected dapp_id:account_id")?;
    Ok(format!("{}:{}", hash(d)?, hash(a)?))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedCallback {
    pub label: String,
    pub cause_msg_hash: String,
    pub submitted_at: u64,
    pub timeout_seconds: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub address: String,
    pub observed_at: Option<u64>,
    pub balances: BTreeMap<String, String>,
    pub seen: BTreeMap<String, u64>,
    pub callbacks: BTreeMap<String, Value>,
    pub last_report: Option<Value>,
}
#[derive(Clone, Debug)]
pub struct Window {
    pub from: u64,
    pub to: u64,
}
/// Validate every page before returning any event; callers commit only full reads.
pub fn event_pages(pages: &[Value], requested: &str, window: &Window) -> Result<Vec<Value>> {
    if pages.is_empty() || pages.len() > 100 {
        return Err("expected 1..100 event pages".into());
    }
    let requested = address(requested)?;
    let (dapp, account) = requested.split_once(':').unwrap();
    let mut rows = Vec::new();
    let mut previous: Option<String> = None;
    for (i, response) in pages.iter().enumerate() {
        if response
            .get("errors")
            .is_some_and(|e| !e.is_null() && e.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Err("GraphQL returned errors".into());
        }
        let page = response
            .pointer("/data/blockchain/avm_events")
            .ok_or("missing event page")?;
        let edges = page["edges"].as_array().ok_or("missing edges")?;
        if edges.len() > 50 {
            return Err("event page exceeds 50 rows".into());
        }
        for edge in edges {
            let n = &edge["node"];
            if n["src_dapp_id"] != dapp || n["src_account"] != account {
                return Err("event belongs to another address".into());
            }
            let order = n["chain_order"].as_str().ok_or("missing chain_order")?;
            if order.is_empty()
                || order.len() > 512
                || previous.as_ref().is_some_and(|p| order <= p.as_str())
            {
                return Err("event cursor does not advance".into());
            }
            let time = n["time"].as_u64().ok_or("invalid event time")?;
            if time < window.from || time > window.to {
                return Err("event lies outside requested time window".into());
            }
            n["event_name"].as_str().ok_or("missing event name")?;
            hash(n["tx_hash"].as_str().ok_or("missing transaction hash")?)?;
            if !n["topics"].is_array() || !n["fields"].is_array() {
                return Err("invalid event payload".into());
            }
            let mut names = BTreeSet::new();
            for f in n["fields"].as_array().unwrap() {
                let name = f["name"].as_str().ok_or("invalid field name")?;
                if !names.insert(name) || !f["type"].is_string() || !f["value"].is_string() {
                    return Err("duplicate or invalid event field".into());
                }
            }
            previous = Some(order.into());
            rows.push(n.clone());
        }
        let more = page["pageInfo"]["hasNextPage"]
            .as_bool()
            .ok_or("missing hasNextPage")?;
        if more != (i + 1 < pages.len()) {
            return Err("incomplete or excess event pages".into());
        }
        if more
            && (edges.is_empty() || page["pageInfo"]["endCursor"].as_str() != previous.as_deref())
        {
            return Err("invalid pagination cursor".into());
        }
    }
    Ok(rows)
}
fn callback(event: &Value) -> Result<Value> {
    let topics = event["topics"]
        .as_array()
        .ok_or("missing callback topics")?;
    if topics.len() != 1 {
        return Err("wallet.callback must have one cause hash topic".into());
    }
    let cause = hash(topics[0].as_str().ok_or("invalid callback topic")?)?;
    let fields = event["fields"]
        .as_array()
        .ok_or("missing callback fields")?;
    let field = |name: &str, ty: &str| -> Result<&str> {
        let f = fields
            .iter()
            .find(|f| f["name"] == name)
            .ok_or(format!("missing callback {name}"))?;
        if f["type"] != ty {
            return Err(format!("invalid type for callback {name}"));
        }
        f["value"]
            .as_str()
            .ok_or("invalid callback field value".into())
    };
    let status = field("status_code", "u64")?
        .parse::<u32>()
        .map_err(|_| "invalid callback status")?;
    // CurrencyAmounts::canonical_bytes consists of sorted 20-byte entries,
    // without the count prefix of the containing message.
    let raw =
        hex::decode(field("extra", "data")?).map_err(|_| "invalid returned currency bytes")?;
    if raw.len() % 20 != 0 || raw.len() > 20 * 4096 {
        return Err("invalid returned currency length".into());
    }
    let mut returned = BTreeMap::new();
    let mut prior = None;
    for entry in raw.chunks_exact(20) {
        let id = u32::from_le_bytes(entry[..4].try_into().unwrap());
        if prior.is_some_and(|p| p >= id) {
            return Err("returned currencies are not sorted and unique".into());
        }
        returned.insert(
            id.to_string(),
            u128::from_le_bytes(entry[4..].try_into().unwrap()).to_string(),
        );
        prior = Some(id);
    }
    Ok(
        json!({"cause_msg_hash":cause,"status_code":status,"returned_currencies":returned,"chain_order":event["chain_order"],"transaction_hash":event["tx_hash"],"time":event["time"]}),
    )
}

pub fn analyze(
    requested: &str,
    account_response: &Value,
    pages: &[Value],
    previous: &State,
    expected: &[ExpectedCallback],
    min_shell: u128,
    window: Window,
) -> Result<State> {
    let requested = address(requested)?;
    if window.from > window.to || window.to > u32::MAX as u64 {
        return Err("invalid block time window".into());
    }
    if previous.version != 0 && (previous.version != 1 || previous.address != requested) {
        return Err("checkpoint version/address mismatch".into());
    }
    if previous.observed_at.is_some_and(|t| t > window.to) {
        return Err("clock moved backwards".into());
    }
    if expected.len() > 1000 {
        return Err("watchlist exceeds 1000 entries".into());
    }
    let mut watched = BTreeSet::new();
    for e in expected {
        if e.label.is_empty()
            || e.label.len() > 256
            || e.timeout_seconds == 0
            || e.submitted_at > window.to
            || !watched.insert(hash(&e.cause_msg_hash)?)
        {
            return Err("invalid or duplicate expected callback".into());
        }
    }
    let account = avm_shellnet_explorer::decode_account(account_response)?;
    if account["account_id"] != requested.split_once(':').unwrap().1 {
        return Err("account response belongs to another address".into());
    }
    let mut balances = BTreeMap::new();
    for (id, value) in account["balances"].as_object().ok_or("missing balances")? {
        let s = value.as_str().ok_or("invalid balance")?;
        s.parse::<u128>().map_err(|_| "invalid balance amount")?;
        balances.insert(id.clone(), s.to_string());
    }
    let events = event_pages(pages, &requested, &window)?;
    let mut next = previous.clone();
    next.version = 1;
    next.address = requested.clone();
    next.callbacks.retain(|h, _| watched.contains(h));
    next.seen.retain(|_, t| *t >= window.from);
    let mut activity = Vec::new();
    for event in &events {
        if event["event_name"] == "wallet.callback" {
            let c = callback(event)?;
            let cause = c["cause_msg_hash"].as_str().unwrap();
            if watched.contains(cause) {
                if let Some(old) = next.callbacks.get(cause) {
                    if old != &c {
                        return Err("conflicting callbacks for watched cause hash".into());
                    }
                }
                next.callbacks.insert(cause.into(), c.clone());
            }
            if !next
                .seen
                .contains_key(event["chain_order"].as_str().unwrap())
            {
                activity.push(json!({"kind":"callback_observed","callback":c}));
            }
        } else if !next
            .seen
            .contains_key(event["chain_order"].as_str().unwrap())
        {
            activity.push(json!({"kind":"contract_event","event":event}));
        }
        next.seen.insert(
            event["chain_order"].as_str().unwrap().into(),
            event["time"].as_u64().unwrap(),
        );
    }
    if next.seen.len() > 10000 {
        return Err("checkpoint event limit exceeded; shorten lookback".into());
    }
    let mut deltas = Vec::new();
    if previous.observed_at.is_some() {
        let ids: BTreeSet<_> = previous.balances.keys().chain(balances.keys()).collect();
        for id in ids {
            let old = previous
                .balances
                .get(id)
                .map(String::as_str)
                .unwrap_or("0")
                .parse::<u128>()
                .map_err(|_| "invalid checkpoint balance")?;
            let new = balances
                .get(id)
                .map(String::as_str)
                .unwrap_or("0")
                .parse::<u128>()
                .unwrap();
            if old != new {
                deltas.push(json!({"currency_id":id,"before":old.to_string(),"after":new.to_string(),"direction":if new>old{"increase"}else{"decrease"},"amount":new.abs_diff(old).to_string(),"interpretation":"net_balance_change"}));
            }
        }
    }
    let shell = balances
        .get("2")
        .map(String::as_str)
        .unwrap_or("0")
        .parse::<u128>()
        .unwrap();
    let mut alerts = Vec::new();
    if shell < min_shell {
        alerts.push(json!({"kind":"low_shell","balance":shell.to_string(),"threshold":min_shell.to_string()}));
    }
    if account["state"] != "active" {
        alerts.push(json!({"kind":"account_not_active","state":account["state"]}));
    }
    if previous.observed_at.is_some_and(|t| t < window.from) {
        alerts.push(json!({"kind":"observation_gap","previous_observed_at":previous.observed_at,"window_from":window.from}));
    }
    let mut tracked = Vec::new();
    for e in expected {
        let cause = hash(&e.cause_msg_hash)?;
        let result = if let Some(c) = next.callbacks.get(&cause) {
            if c["time"].as_u64().ok_or("invalid stored callback time")? < e.submitted_at {
                return Err("callback predates declared submission".into());
            }
            let status = c["status_code"]
                .as_u64()
                .ok_or("invalid stored callback status")?;
            if status != 0 {
                alerts.push(json!({"kind":"callback_execution_failed","label":e.label,"cause_msg_hash":cause,"status_code":status}));
            }
            json!({"label":e.label,"cause_msg_hash":cause,"status":if status==0{"callback_success_observed"}else{"callback_failure_observed"},"callback":c})
        } else {
            let age = window.to - e.submitted_at;
            if age >= e.timeout_seconds {
                alerts.push(json!({"kind":"callback_unconfirmed","label":e.label,"cause_msg_hash":cause,"age_seconds":age}));
            }
            json!({"label":e.label,"cause_msg_hash":cause,"status":"callback_not_observed","age_seconds":age,"submission_before_window":e.submitted_at<window.from})
        };
        tracked.push(result);
    }
    next.observed_at = Some(window.to);
    next.balances = balances;
    next.last_report = Some(
        json!({"format":"avm-wallet-monitor/v1","address":requested,"observed_at":window.to,"window":{"from":window.from,"to":window.to},"initial_observation":previous.observed_at.is_none(),"account":account,"balance_changes":deltas,"new_activity":activity,"tracked_callbacks":tracked,"alerts":alerts,"coverage":"bounded_time_window_from_block_manager","transfer_interpretation":"net_changes_do_not_identify_individual_transfers"}),
    );
    Ok(next)
}
