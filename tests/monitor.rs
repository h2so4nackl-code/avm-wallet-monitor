use avm_wallet_monitor::{ExpectedCallback, State, Window, analyze, event_pages};
use serde_json::{Value, json};
const ADDRESS: &str = "d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38:d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38";
const NOW: u64 = 1795919000;
fn account() -> Value {
    serde_json::from_str(include_str!("../examples/account.json")).unwrap()
}
fn pages() -> Vec<Value> {
    serde_json::from_str(include_str!("../examples/event-pages.json")).unwrap()
}
fn expected() -> Vec<ExpectedCallback> {
    serde_json::from_str(include_str!("../examples/watchlist.json")).unwrap()
}
fn window() -> Window {
    Window {
        from: NOW - 86400,
        to: NOW,
    }
}
fn empty() -> Vec<Value> {
    vec![
        json!({"data":{"blockchain":{"avm_events":{"edges":[],"pageInfo":{"hasNextPage":false,"endCursor":null}}}}}),
    ]
}
fn run(
    state: &State,
    pages: &[Value],
    watch: &[ExpectedCallback],
    min: u128,
) -> Result<State, String> {
    analyze(ADDRESS, &account(), pages, state, watch, min, window())
}
fn node_mut(pages: &mut [Value]) -> &mut Value {
    &mut pages[0]["data"]["blockchain"]["avm_events"]["edges"][0]["node"]
}
#[test]
fn real_callback_correlates_and_replay_is_deduplicated() {
    let first = run(&State::default(), &pages(), &expected(), 0).unwrap();
    let r = first.last_report.as_ref().unwrap();
    assert_eq!(
        r["tracked_callbacks"][0]["status"],
        "callback_success_observed"
    );
    assert_eq!(r["new_activity"].as_array().unwrap().len(), 1);
    let second = run(&first, &pages(), &expected(), 0).unwrap();
    assert!(
        second.last_report.unwrap()["new_activity"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn pending_only_alerts_at_timeout_and_never_claims_failure() {
    let mut watch = expected();
    watch[0].submitted_at = NOW - 119;
    let first = run(&State::default(), &empty(), &watch, 0).unwrap();
    assert!(
        first.last_report.unwrap()["alerts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    watch[0].submitted_at = NOW - 120;
    let r = run(&State::default(), &empty(), &watch, 0)
        .unwrap()
        .last_report
        .unwrap();
    assert_eq!(r["alerts"][0]["kind"], "callback_unconfirmed");
    assert_eq!(r["tracked_callbacks"][0]["status"], "callback_not_observed");
}
#[test]
fn callback_failure_preserves_returned_u128_currency() {
    let mut p = pages();
    let fields = node_mut(&mut p)["fields"].as_array_mut().unwrap();
    fields[1]["value"] = json!("1704");
    let mut extra = 2u32.to_le_bytes().to_vec();
    extra.extend(u128::MAX.to_le_bytes());
    fields[0]["value"] = json!(hex::encode(extra));
    let r = run(&State::default(), &p, &expected(), 0)
        .unwrap()
        .last_report
        .unwrap();
    assert_eq!(r["alerts"][0]["kind"], "callback_execution_failed");
    assert_eq!(
        r["tracked_callbacks"][0]["callback"]["returned_currencies"]["2"],
        u128::MAX.to_string()
    );
}
#[test]
fn low_balance_boundary_and_exact_net_changes() {
    let first = run(&State::default(), &empty(), &[], 0).unwrap();
    let balance = first.balances["2"].parse::<u128>().unwrap();
    assert!(
        run(&first, &empty(), &[], balance)
            .unwrap()
            .last_report
            .unwrap()["alerts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        run(&first, &empty(), &[], balance + 1)
            .unwrap()
            .last_report
            .unwrap()["alerts"][0]["kind"],
        "low_shell"
    );
    let mut previous = first;
    previous.balances.insert("2".into(), u128::MAX.to_string());
    previous.balances.insert("9".into(), u128::MAX.to_string());
    let r = run(&previous, &empty(), &[], 0)
        .unwrap()
        .last_report
        .unwrap();
    assert_eq!(
        r["balance_changes"][0]["amount"],
        (u128::MAX - balance).to_string()
    );
    assert_eq!(r["balance_changes"][1]["amount"], u128::MAX.to_string());
    assert_eq!(
        r["balance_changes"][1]["interpretation"],
        "net_balance_change"
    );
}
#[test]
fn late_indexed_event_below_prior_cursor_is_seen_on_overlap() {
    let mut high = pages();
    node_mut(&mut high)["chain_order"] = json!("z");
    node_mut(&mut high)["event_name"] = json!("custom.event");
    let first = run(&State::default(), &high, &[], 0).unwrap();
    let mut next = pages();
    node_mut(&mut next)["chain_order"] = json!("a");
    next[0]["data"]["blockchain"]["avm_events"]["edges"]
        .as_array_mut()
        .unwrap()
        .push(high[0]["data"]["blockchain"]["avm_events"]["edges"][0].clone());
    let r = run(&first, &next, &[], 0).unwrap().last_report.unwrap();
    assert_eq!(r["new_activity"].as_array().unwrap().len(), 1);
}
#[test]
fn stored_callback_survives_window_and_watch_can_be_added_later() {
    let first = run(&State::default(), &pages(), &[], 0).unwrap();
    let second = run(&first, &pages(), &expected(), 0).unwrap();
    assert_eq!(second.callbacks.len(), 1);
    let later = analyze(
        ADDRESS,
        &account(),
        &empty(),
        &second,
        &expected(),
        0,
        Window {
            from: NOW + 1,
            to: NOW + 86401,
        },
    )
    .unwrap();
    assert_eq!(
        later.last_report.unwrap()["tracked_callbacks"][0]["status"],
        "callback_success_observed"
    );
}
#[test]
fn wrong_account_checkpoint_and_backwards_clock_fail() {
    let other = format!("{}:{}", "0".repeat(64), "1".repeat(64));
    assert!(
        analyze(
            &other,
            &account(),
            &empty(),
            &State::default(),
            &[],
            0,
            window()
        )
        .is_err()
    );
    let mut first = run(&State::default(), &empty(), &[], 0).unwrap();
    first.address = other;
    assert!(run(&first, &empty(), &[], 0).is_err());
    first.address = ADDRESS.into();
    first.observed_at = Some(NOW + 1);
    assert!(run(&first, &empty(), &[], 0).is_err());
    let mut corrupt = account();
    corrupt["boc"] = json!("!");
    assert!(
        analyze(
            ADDRESS,
            &corrupt,
            &empty(),
            &State::default(),
            &[],
            0,
            window()
        )
        .is_err()
    );
}
#[test]
fn rejects_unrelated_out_of_order_out_of_window_and_error_pages() {
    for key in ["src_account", "src_dapp_id"] {
        let mut p = pages();
        node_mut(&mut p)[key] = json!("0".repeat(64));
        assert!(event_pages(&p, ADDRESS, &window()).is_err());
    }
    let mut p = pages();
    let duplicate = p[0]["data"]["blockchain"]["avm_events"]["edges"][0].clone();
    p[0]["data"]["blockchain"]["avm_events"]["edges"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    assert!(event_pages(&p, ADDRESS, &window()).is_err());
    let mut p = pages();
    node_mut(&mut p)["time"] = json!(NOW + 1);
    assert!(event_pages(&p, ADDRESS, &window()).is_err());
    let mut p = pages();
    p[0]["errors"] = json!([{"message":"partial"}]);
    assert!(event_pages(&p, ADDRESS, &window()).is_err());
}
#[test]
fn validates_multi_page_cursor_and_completeness() {
    let mut p = pages();
    p[0]["data"]["blockchain"]["avm_events"]["pageInfo"]["hasNextPage"] = json!(true);
    assert!(event_pages(&p, ADDRESS, &window()).is_err());
    p.push(empty().remove(0));
    assert_eq!(event_pages(&p, ADDRESS, &window()).unwrap().len(), 1);
    p[0]["data"]["blockchain"]["avm_events"]["pageInfo"]["endCursor"] = json!("wrong");
    assert!(event_pages(&p, ADDRESS, &window()).is_err());
}
#[test]
fn rejects_malformed_callback_fields_topics_and_currency_bytes() {
    for variation in 0..5 {
        let mut p = pages();
        let n = node_mut(&mut p);
        match variation {
            0 => n["topics"] = json!([]),
            1 => n["fields"][0]["value"] = json!("00"),
            2 => n["fields"][1]["type"] = json!("data"),
            3 => n["fields"][1]["value"] = json!("4294967296"),
            _ => {
                let f = n["fields"][0].clone();
                n["fields"].as_array_mut().unwrap().push(f);
            }
        };
        assert!(
            run(&State::default(), &p, &expected(), 0).is_err(),
            "{variation}"
        );
    }
}
#[test]
fn rejects_duplicate_future_and_predated_expectations() {
    let mut e = expected();
    e.push(e[0].clone());
    assert!(run(&State::default(), &pages(), &e, 0).is_err());
    e.pop();
    e[0].submitted_at = NOW + 1;
    assert!(run(&State::default(), &pages(), &e, 0).is_err());
    e[0].submitted_at = NOW - 1;
    assert!(run(&State::default(), &pages(), &e, 0).is_err());
}
#[test]
fn long_observation_gap_is_explicit() {
    let mut first = run(&State::default(), &empty(), &[], 0).unwrap();
    first.observed_at = Some(window().from - 1);
    assert_eq!(
        run(&first, &empty(), &[], 0).unwrap().last_report.unwrap()["alerts"][0]["kind"],
        "observation_gap"
    );
}
#[test]
fn cli_checkpoint_replay_error_and_lock_protection() {
    let dir = std::env::temp_dir().join(format!("avm-wallet-monitor-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let state = dir.join("state.json");
    let events = dir.join("events.json");
    std::fs::write(&events, serde_json::to_vec(&pages()).unwrap()).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_avm-wallet-monitor"))
            .args([
                "--address",
                ADDRESS,
                "--snapshot",
                concat!(env!("CARGO_MANIFEST_DIR"), "/examples/account.json"),
                "--events",
            ])
            .arg(&events)
            .args([
                "--now",
                &NOW.to_string(),
                "--min-shell",
                "0",
                "--json",
                "--state",
            ])
            .arg(&state)
            .output()
            .unwrap()
    };
    let out = run();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run();
    assert_eq!(out.status.code(), Some(0));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(r["new_activity"].as_array().unwrap().is_empty());
    let checkpoint = std::fs::read(&state).unwrap();
    std::fs::write(&events, b"[]").unwrap();
    assert_eq!(run().status.code(), Some(1));
    assert_eq!(std::fs::read(&state).unwrap(), checkpoint);
    std::fs::write(dir.join("state.json.lock"), "test lock").unwrap();
    assert_eq!(run().status.code(), Some(1));
    assert_eq!(std::fs::read(&state).unwrap(), checkpoint);
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn cli_low_shell_alert_returns_two_and_persists_report() {
    let dir = std::env::temp_dir().join(format!("avm-wallet-alert-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let state = dir.join("state.json");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_avm-wallet-monitor"))
        .args([
            "--address",
            ADDRESS,
            "--snapshot",
            concat!(env!("CARGO_MANIFEST_DIR"), "/examples/account.json"),
            "--events",
            concat!(env!("CARGO_MANIFEST_DIR"), "/examples/event-pages.json"),
            "--now",
            &NOW.to_string(),
            "--min-shell",
            &u128::MAX.to_string(),
            "--json",
            "--state",
        ])
        .arg(&state)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["alerts"][0]["kind"], "low_shell");
    let saved: State = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
    assert_eq!(saved.last_report.unwrap(), r);
    std::fs::remove_dir_all(dir).unwrap();
}
