use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const ADDRESS: &str = "d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38:d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38";
const NOW: &str = "1795919000";
struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup(label: &str, threshold: &str, code: i32) -> Cleanup {
    let dir = std::env::temp_dir().join(format!("avm-checkpoint-{}-{label}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir = Cleanup(dir);
    let output = Command::new(env!("CARGO_BIN_EXE_avm-wallet-monitor"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", "")
        .args([
            "--address",
            ADDRESS,
            "--snapshot",
            "examples/account.json",
            "--events",
            "examples/event-pages.json",
            "--now",
            NOW,
            "--watchlist",
            "examples/watchlist.json",
            "--min-shell",
            threshold,
            "--state",
        ])
        .arg(dir.0.join("state.json"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    dir
}

fn inspect(dir: &Path, address: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_avm-wallet-monitor"))
        .env("PATH", "")
        .args([
            "--inspect-checkpoint",
            "--address",
            address,
            "--json",
            "--state",
        ])
        .arg(dir.join("state.json"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn cli_inspects_checkpoint_without_writes_or_lock_and_explicit_age_boundary() {
    let dir = setup("healthy", "0", 0);
    let checkpoint = dir.0.join("state.json");
    let bytes = fs::read(&checkpoint).unwrap();
    let lock = dir.0.join("state.json.lock");
    fs::write(&lock, "sentinel").unwrap();
    let out = inspect(
        &dir.0,
        ADDRESS,
        &[
            "--max-checkpoint-age",
            "10",
            "--reference-unix",
            "1795919010",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["recorded_source_mode"], "offline_snapshot");
    assert_eq!(
        report["recorded_callback_status_counts"]["callback_success_observed"],
        1
    );
    assert_eq!(report["age_check"]["stale"], false);
    let out = inspect(
        &dir.0,
        ADDRESS,
        &[
            "--max-checkpoint-age",
            "10",
            "--reference-unix",
            "1795919011",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["age_check"]["stale"], true);
    assert_eq!(fs::read(checkpoint).unwrap(), bytes);
    assert_eq!(fs::read_to_string(lock).unwrap(), "sentinel");
    assert!(!dir.0.join("state.json.tmp").exists());
    let out = inspect(
        &dir.0,
        ADDRESS,
        &[
            "--max-checkpoint-age",
            "10",
            "--reference-unix",
            "1795918999",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("reference time predates checkpoint"));
}

#[test]
fn cli_separates_recorded_alerts_and_inconsistent_checkpoints() {
    let dir = setup("alert", "340282366920938463463374607431768211455", 2);
    let out = inspect(&dir.0, ADDRESS, &[]);
    assert_eq!(out.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["age_check"], Value::Null);
    assert_eq!(report["recorded_alert_kinds"]["low_shell"], 1);

    let wrong = format!("{}:{}", "a".repeat(64), ADDRESS.split_once(':').unwrap().1);
    assert_eq!(inspect(&dir.0, &wrong, &[]).status.code(), Some(1));
    assert_eq!(
        inspect(&dir.0, ADDRESS, &["--watch"]).status.code(),
        Some(2)
    );
    let file = dir.0.join("state.json");
    let original: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let mut adulterated = original.clone();
    adulterated["last_report"]["account"]["balances"]["2"] = json!("1");
    fs::write(&file, adulterated.to_string()).unwrap();
    let failed = inspect(&dir.0, ADDRESS, &[]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stderr).contains("balances differ"));
    let mut adulterated = original;
    adulterated["last_report"]["tracked_callbacks"][0]["status"] =
        json!("callback_failure_observed");
    fs::write(&file, adulterated.to_string()).unwrap();
    let failed = inspect(&dir.0, ADDRESS, &[]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stderr).contains("callback differs"));
}

#[test]
fn cli_compares_older_checkpoint_without_rewriting_inputs() {
    let dir = setup("compare", "0", 0);
    let later = dir.0.join("state.json");
    let original = fs::read(&later).unwrap();
    let prev = dir.0.join("earlier.json");
    let mut before: Value = serde_json::from_slice(&original).unwrap();
    let previous_time = NOW.parse::<u64>().unwrap() - 1;
    before["observed_at"] = json!(previous_time);
    before["last_report"]["observed_at"] = json!(previous_time);
    before["last_report"]["window"]["to"] = json!(previous_time);
    let earlier_shell = json!("340282366920938463463374607431768211455");
    before["balances"]["2"] = earlier_shell.clone();
    before["last_report"]["account"]["balances"]["2"] = earlier_shell.clone();
    let prior = before.to_string();
    fs::write(&prev, &prior).unwrap();
    let out = inspect(
        &dir.0,
        ADDRESS,
        &["--previous-checkpoint", prev.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let compare = &report["checkpoint_comparison"];
    assert_eq!(compare["elapsed_seconds"], 1);
    let change = &compare["balance_changes"][0];
    assert_eq!(change["before_raw"], earlier_shell);
    assert!(change["delta_raw"].as_str().unwrap().starts_with('-'));
    assert_eq!(fs::read(&later).unwrap(), original);
    assert_eq!(fs::read_to_string(&prev).unwrap(), prior);
    let current_selected_twice = inspect(
        &dir.0,
        ADDRESS,
        &["--previous-checkpoint", later.to_str().unwrap()],
    );
    assert_eq!(current_selected_twice.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&current_selected_twice.stderr).contains("strictly older"));
}
