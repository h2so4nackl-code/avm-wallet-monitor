#![forbid(unsafe_code)]
use avm_wallet_monitor::{ExpectedCallback, MAX_BYTES, READER, State, Window, address, analyze};
use clap::Parser;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Parser)]
#[command(
    version,
    about = "Read-only Shellnet balance and wallet.callback monitor"
)]
struct Cli {
    #[arg(long)]
    address: String,
    /// Inspect the local checkpoint, without contacting Shellnet or taking the writer lock.
    #[arg(long, conflicts_with_all = ["min_shell", "watchlist", "lookback_seconds", "watch",
              "interval_seconds", "iterations", "snapshot", "events", "now", "export_dir"])]
    inspect_checkpoint: bool,
    /// Compare a previous checkpoint for the same wallet without a network read or writes.
    #[arg(long, requires = "inspect_checkpoint")]
    previous_checkpoint: Option<PathBuf>,
    /// Optional maximum saved observation age, in seconds.
    #[arg(long, requires = "inspect_checkpoint")]
    max_checkpoint_age: Option<u64>,
    /// Explicit comparison clock in Unix seconds; defaults to the current system clock.
    #[arg(long, requires = "max_checkpoint_age")]
    reference_unix: Option<u64>,
    /// SHELL currency ID 2, in raw integer units.
    #[arg(long, default_value = "1000000")]
    min_shell: u128,
    #[arg(long, default_value = "monitor-state.json")]
    state: PathBuf,
    /// JSON array of expected callbacks, identified by INTERNAL cause_msg_hash.
    #[arg(long)]
    watchlist: Option<PathBuf>,
    #[arg(long, default_value_t = 86400)]
    lookback_seconds: u64,
    #[arg(long)]
    watch: bool,
    #[arg(long, default_value_t = 30)]
    interval_seconds: u64,
    /// Finite number of polls in watch mode. Omit for continuous monitoring.
    #[arg(long)]
    iterations: Option<u32>,
    /// Raw /v2/account JSON; requires --events and --now. No network reads.
    #[arg(long)]
    snapshot: Option<PathBuf>,
    /// JSON array of raw ascending GraphQL pages, with hasNextPage/endCursor.
    #[arg(long)]
    events: Option<PathBuf>,
    #[arg(long)]
    now: Option<u64>,
    #[arg(long)]
    json: bool,
    /// Save raw inputs and report in a NEW directory (single poll only).
    #[arg(long)]
    export_dir: Option<PathBuf>,
}
fn read(path: &Path) -> Result<Vec<u8>> {
    if !path.metadata()?.is_file() {
        return Err("input must be a regular file".into());
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The metadata check may race with a path replacement. Never block on a FIFO.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("input must be a regular file".into());
    }
    if metadata.len() > MAX_BYTES {
        return Err("input exceeds 16 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("input exceeds 16 MiB".into());
    }
    Ok(bytes)
}
fn fetch(url: &str, body: Option<Value>) -> Result<Value> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--disable",
        "--globoff",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "30",
        "--max-filesize",
        "16777216",
        url,
    ]);
    if let Some(body) = body {
        cmd.args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            &body.to_string(),
        ]);
    }
    let out = cmd
        .output()
        .map_err(|_| "curl is required for live reads")?;
    if !out.status.success() {
        return Err(format!(
            "Shellnet read failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    if out.stdout.len() as u64 > MAX_BYTES {
        return Err("response exceeds 16 MiB".into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}
fn events(requested: &str, window: &Window) -> Result<Vec<Value>> {
    let (d, a) = requested.split_once(':').unwrap();
    let mut pages = Vec::new();
    let mut after = Value::Null;
    let mut size = 0;
    for _ in 0..100 {
        let query = "query($d:String,$a:String,$after:String,$from:Int,$to:Int){blockchain{avm_events(src_dapp_id:$d,src_account:$a,first:50,after:$after,time_from:$from,time_to:$to){pageInfo{hasNextPage endCursor}edges{node{chain_order time tx_hash src_dapp_id src_account event_name topics fields{name type value}}}}}}";
        let response = fetch(
            &format!("{READER}/graphql"),
            Some(
                json!({"query":query,"variables":{"d":d,"a":a,"after":after,"from":window.from,"to":window.to}}),
            ),
        )?;
        size += serde_json::to_vec(&response)?.len();
        if size as u64 > MAX_BYTES {
            return Err("combined event pages exceed 16 MiB".into());
        }
        let page = response
            .pointer("/data/blockchain/avm_events")
            .ok_or("missing GraphQL page")?;
        let more = page["pageInfo"]["hasNextPage"]
            .as_bool()
            .ok_or("missing pagination flag")?;
        let cursor = page["pageInfo"]["endCursor"].clone();
        if more && (!cursor.is_string() || cursor == after) {
            return Err("pagination does not advance".into());
        }
        pages.push(response);
        // Validate the complete prefix by temporarily marking its final page final.
        let mut prefix = pages.clone();
        *prefix
            .last_mut()
            .unwrap()
            .pointer_mut("/data/blockchain/avm_events/pageInfo/hasNextPage")
            .unwrap() = json!(false);
        avm_wallet_monitor::event_pages(&prefix, requested, window)?;
        if !more {
            return Ok(pages);
        }
        after = cursor;
    }
    Err("event page limit exceeded; shorten lookback".into())
}
struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}
fn save(path: &Path, state: &State) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    if bytes.len() as u64 + 1 > MAX_BYTES {
        return Err("checkpoint exceeds 16 MiB; shorten lookback".into());
    }
    let tmp = sibling(path, ".tmp");
    let mut file = File::options().write(true).create_new(true).open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        writeln!(file)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn run() -> Result<u8> {
    let cli = Cli::parse();
    let requested = address(&cli.address)?;
    if cli.inspect_checkpoint {
        let state: State = serde_json::from_slice(&read(&cli.state)?)?;
        let age_limit = if let Some(maximum) = cli.max_checkpoint_age {
            let reference = match cli.reference_unix {
                Some(at) => at,
                None => SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            };
            Some((reference, maximum))
        } else {
            None
        };
        let report = avm_wallet_monitor::checkpoint::inspect(&state, &requested, age_limit)?;
        let comparison = cli
            .previous_checkpoint
            .as_ref()
            .map(|path| -> Result<Value> {
                let previous: State = serde_json::from_slice(&read(path)?)?;
                Ok(avm_wallet_monitor::checkpoint::compare(
                    &previous, &state, &requested,
                )?)
            })
            .transpose()?;
        let mut report = report;
        if let Some(comparison) = comparison {
            report["checkpoint_comparison"] = comparison;
        }
        if cli.json {
            serde_json::to_writer_pretty(std::io::stdout(), &report)?;
            println!();
        } else {
            println!("AVM Wallet Monitor (saved checkpoint)\nAddress  {requested}");
            println!(
                "Observed {} ({})",
                report["observed_at"], report["recorded_source_mode"]
            );
            println!(
                "Recorded SHELL raw: {}\nRecorded alerts: {}",
                report["recorded_shell_raw"].as_str().unwrap(),
                report["recorded_alert_count"]
            );
            if report["age_check"].is_object() {
                println!(
                    "Observation age: {} seconds; stale: {}",
                    report["age_check"]["observed_age_seconds"], report["age_check"]["stale"]
                );
            }
            if let Some(delta) = report.get("checkpoint_comparison") {
                println!("Previous observation: {}", delta["previous_observed_at"]);
                println!(
                    "Currencies changed: {}",
                    delta["balance_changes"].as_array().unwrap().len()
                );
                println!(
                    "Tracked statuses changed: {}",
                    delta["tracked_status_changes"].as_array().unwrap().len()
                );
            }
            println!("Recorded evidence only. No current network reading.");
        }
        return Ok(
            if report["recorded_alert_count"] != 0 || report["age_check"]["stale"] == true {
                2
            } else {
                0
            },
        );
    }
    let offline = cli.snapshot.is_some();
    if offline != (cli.events.is_some() && cli.now.is_some())
        || (!offline && (cli.events.is_some() || cli.now.is_some()))
    {
        return Err("offline mode requires --snapshot, --events and --now together".into());
    }
    if cli.lookback_seconds == 0 || cli.lookback_seconds > 30 * 86400 {
        return Err("lookback must be 1..2592000 seconds".into());
    }
    if cli.watch && (offline || cli.export_dir.is_some() || cli.interval_seconds < 5) {
        return Err("watch requires live mode, interval >=5, and no export directory".into());
    }
    if cli.iterations.is_some_and(|n| n == 0) || (!cli.watch && cli.iterations.is_some()) {
        return Err("positive --iterations requires --watch".into());
    }
    let lockpath = sibling(&cli.state, ".lock");
    let mut lock = File::options()
        .write(true)
        .create_new(true)
        .open(&lockpath)
        .map_err(|e| format!("cannot lock checkpoint {}: {e}", lockpath.display()))?;
    let _lock = Lock(lockpath);
    writeln!(lock, "pid={}", std::process::id())?;
    let mut state: State = if cli.state.try_exists()? {
        let s: State = serde_json::from_slice(&read(&cli.state)?)?;
        if s.version != 1 {
            return Err("unsupported checkpoint version".into());
        }
        s
    } else {
        State::default()
    };
    let mut polls = 0;
    loop {
        let now = cli
            .now
            .unwrap_or(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
        let window = Window {
            from: now.saturating_sub(cli.lookback_seconds),
            to: now,
        };
        let account = match &cli.snapshot {
            Some(p) => serde_json::from_slice(&read(p)?)?,
            None => {
                let (d, a) = requested.split_once(':').unwrap();
                fetch(
                    &format!("{READER}/v2/account?account_id={a}&dapp_id={d}"),
                    None,
                )?
            }
        };
        let pages = match &cli.events {
            Some(p) => serde_json::from_slice(&read(p)?)?,
            None => events(&requested, &window)?,
        };
        let expected: Vec<ExpectedCallback> = match &cli.watchlist {
            Some(p) => serde_json::from_slice(&read(p)?)?,
            None => Vec::new(),
        };
        let next = analyze(
            &requested,
            &account,
            &pages,
            &state,
            &expected,
            cli.min_shell,
            window,
        )?;
        let mut report = next.last_report.clone().unwrap();
        report["source"] = json!({"mode":if offline{"offline_snapshot"}else{"live_shellnet"},"reader":if offline{Value::Null}else{json!(READER)}});
        let mut next = next;
        next.last_report = Some(report.clone());
        if let Some(dir) = &cli.export_dir {
            fs::create_dir(dir)?;
            for (name, value) in [
                ("account.json", account),
                ("event-pages.json", json!(pages)),
                ("report.json", report.clone()),
            ] {
                let mut f = File::options()
                    .write(true)
                    .create_new(true)
                    .open(dir.join(name))?;
                serde_json::to_writer_pretty(&mut f, &value)?;
                writeln!(f)?;
            }
        }
        save(&cli.state, &next)?;
        state = next;
        if cli.json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!(
                "AVM Wallet Monitor\nAddress  {requested}\nObserved {now}\nSHELL    {}\nNew events {}",
                report["account"]["balances"]["2"].as_str().unwrap_or("0"),
                report["new_activity"].as_array().unwrap().len()
            );
            for delta in report["balance_changes"].as_array().unwrap() {
                println!(
                    "Balance {} {} {} (net)",
                    delta["currency_id"], delta["direction"], delta["amount"]
                );
            }
            for alert in report["alerts"].as_array().unwrap() {
                println!("ALERT {alert}");
            }
            for tracked in report["tracked_callbacks"].as_array().unwrap() {
                println!("Callback {} {}", tracked["label"], tracked["status"]);
            }
        }
        std::io::stdout().flush()?;
        polls += 1;
        if !cli.watch || cli.iterations.is_some_and(|n| polls >= n) {
            return Ok(if report["alerts"].as_array().unwrap().is_empty() {
                0
            } else {
                2
            });
        }
        std::thread::sleep(Duration::from_secs(cli.interval_seconds));
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("avm-wallet-monitor: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod input_tests {
    use super::*;
    #[test]
    fn oversized_sparse_input_is_rejected() {
        let path =
            std::env::temp_dir().join(format!("avm-wallet-monitor-input-{}", std::process::id()));
        let file = File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(MAX_BYTES + 1).unwrap();
        drop(file);
        let result = read(&path);
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap_err().to_string(), "input exceeds 16 MiB");
    }
}
