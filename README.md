# AVM Wallet Monitor

Read-only Rust CLI for AVM SDK 0.6.7 Shellnet. It observes exact currency balances and `wallet.callback` events, reports net balance changes, and alerts when SHELL is below a threshold or an expected callback has not been observed before a timeout. Version 3.0.0 targets Linux and WSL.

## Features

- Strict AVM account decoding and BLAKE3 state integrity verification using the [pinned Explorer decoder](https://github.com/h2so4nackl-code/avm-shellnet-explorer/tree/e8abb551ce6668012c314bbb7932ed122ffc3da9/rust).
- Exact `u128` amounts represented as decimal strings, including net changes for currencies that disappear from the balance map. SHELL is currency ID `2`; thresholds use raw integer units.
- Wallet callbacks correlated by the internal message's cause hash in the event topic. Status `0` is reported as callback success observed; nonzero status produces an execution-failure alert. Returned currencies are decoded from sorted 20-byte entries.
- Single runs, continuous polling, JSON Lines output and a persistent checkpoint containing the latest report.
- A bounded overlapping event window on every poll, with strict address, ordering, pagination, timestamp and field checks. A late-indexed event below the previous cursor can be discovered on the next scan while still in the window.

The CLI reads public endpoints only. It has no signing, sending, minting or retry-transaction functionality and takes no wallet keys.

## Build

Install Rust 1.99.1, Cargo and curl. Resolved dependencies are locked and the account decoder is pinned to a full Git commit.

```sh
cargo test --locked
cargo build --release --locked
```

## Monitor an address

Replace the example with the full `dapp_id:account_id` of the wallet you want to observe. This public example account has a callback matching the SDK event layout.

```sh
./target/release/avm-wallet-monitor \
  --address d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38:d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38 \
  --min-shell 1000000 \
  --state monitor-state.json \
  --watch --interval-seconds 30 --json
```

Omit `--watch` for a single poll. `--iterations 2` limits watch mode to two polls. Without it, watch mode continues until stopped or a technical error occurs. A minimum five-second delay applies between completed polls. Alerts appear in terminal output or JSON, with no external notification delivery configured. Alerts such as a continuing low balance appear on every affected poll.

The default lookback is 86,400 seconds. Use `--lookback-seconds` between 1 and 2,592,000 seconds. Every scan starts from the beginning of that time window and follows ascending event pages, rather than resuming exclusively after an old cursor. Up to 100 pages of 50 rows are accepted. Response/input files, combined live event responses and checkpoints are limited to 16 MiB. Seen-event storage is limited to 10,000 entries within the retained window.

Exit codes are `0` for a completed poll without alerts, `2` for a completed poll with alerts, and `1` for a technical error. Finite watch mode returns the last poll's alert status. Argument syntax errors use Clap's exit code `2`. Technical errors stop watch mode and leave the previous checkpoint intact. The first poll establishes the balance baseline and reports events found in the window as observed history; it does not infer earlier balance changes.

## Track an expected callback

Supply `--watchlist watchlist.json` with an array of at most 1,000 entries. The file is reloaded on every poll.

```json
[
  {
    "label": "My internal send",
    "cause_msg_hash": "<64 hex digits of the INTERNAL message hash>",
    "submitted_at": 1795918583,
    "timeout_seconds": 120
  }
]
```

Use the cause hash of the actual internal message that requested a callback. The external `wallet.send` submission hash is a different identity and cannot be substituted. The monitor does not discover internal hashes from an external submission receipt. A submitted time must be no later than the observation time, and a matched callback must be no earlier than that submission.

A missing callback produces `callback_not_observed`, followed by a `callback_unconfirmed` alert when its age reaches the timeout. This means the observer lacks that callback; it does not prove delivery failure or justify resending. Observed nonzero callback status produces `callback_failure_observed` and `callback_execution_failed`. A callback retained in the checkpoint remains available after it leaves the scan window while its cause hash remains on the watchlist. Removing it from the watchlist drops that retained correlation on the next successful poll.

`examples/watchlist.json` names a public historical cause hash. Its submission timestamp is an illustrative value one second before the observed callback, not a recovered transaction submission timestamp. Replace it with your own declared submission time for operational use.

## Saved evidence and replay

`--export-dir NEW_DIRECTORY` saves raw `account.json`, an array of `event-pages.json`, and `report.json` for a single poll. Existing directories are rejected. Filesystem failures can leave a partially exported directory. The checkpoint is a separate file and includes the last completed report.

Replay the included public account snapshot and callback fixture without network access.

```sh
./target/release/avm-wallet-monitor \
  --address d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38:d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38 \
  --snapshot examples/account.json \
  --events examples/event-pages.json \
  --now 1795919000 \
  --watchlist examples/watchlist.json \
  --state replay-state.json --min-shell 0 --json
```

The three offline flags must be supplied together and cannot be used with watch mode. Event fixtures are an array of raw GraphQL responses with `hasNextPage` and `endCursor`. `examples/event-pages.json` is a normalized single-page fixture containing the public callback from `evidence/callback-discovery.json`; the original discovery used a descending last-event query and has different pagination metadata. `evidence/live/event-pages.json` contains the unmodified ascending responses used by the live monitor.

Checkpoint writes use a same-directory temporary file, file synchronization and atomic rename on Linux. An exclusive `.lock` file prevents two monitors from using the same checkpoint. Normal completion and ordinary errors remove the lock. A forced termination can leave `.lock` or `.tmp` files. After verifying no process still uses the checkpoint, remove those stale files before restarting. The checkpoint directory must already exist. Checkpoints are local trusted data; the monitor does not authenticate edits to them. The latest persisted report allows recovery if terminal output fails after a successful checkpoint write. This is not exactly-once delivery to an external consumer.

## Inspect a checkpoint without polling

```sh
./target/release/avm-wallet-monitor \
  --address d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38:d36efd5f50ca2c331152d85757c15e7c6dd6babcbaa8692862eece30752e2e38 \
  --state replay-state.json --inspect-checkpoint \
  --max-checkpoint-age 60 --reference-unix 1795919050 --json
```

This shows the last recorded source mode, exact SHELL balance, callback
status counts and recorded alert kinds. It checks consistency against the
saved full address, balances, times and retained callback records. It
does not overwrite the checkpoint or acquire the writer lock. Omit
`--max-checkpoint-age` to skip age checking. With that option, omit
`--reference-unix` to use the current local system clock; an observation is
stale when its age exceeds the threshold.

Exit 0 means the saved checkpoint passed these consistency checks, shows
no recorded alerts and did not exceed any requested age limit. Exit 2
means it records alerts or exceeded that age limit. Exit 1 indicates an
unreadable, incompatible or inconsistent checkpoint. The tool does not
rerun alert logic or authenticate saved bytes. Even a recent, consistent
checkpoint is not a current wallet reading or proof that an expected
callback did or did not happen.

## Interpretation and limits

Balance differences are net changes between two reads. Fees, rent, refunds and multiple transfers can contribute. The tool does not reconstruct individual transfers, their counterparties or a complete transaction history. Generic contract events are displayed as events without assigning transfer semantics. Account and event reads occur separately and are not an atomic chain snapshot.

`wallet.callback` interpretation assumes the monitored contract follows the SDK wallet convention. The tool does not verify that contract's code identity or authenticate callback semantics merely from the event name. Use Contract Inspector separately when code comparison is needed. It does not query producer queue statuses or claim finality for external submissions. Callback and account readback authenticity/finality rely on the Block Manager.

Late indexing is mitigated only inside the configured window. Events indexed after they fall outside it can be missed. An interruption longer than the window produces an `observation_gap` alert. An expected callback whose submission predates the window is explicitly marked. A new or missing AVM account, a native TVM account, malformed input or a network error yields a technical error rather than an invented zero balance. The polling process is not installed as a background service by this repository.

## Validation

On 29 November 2026, all 14 integration tests passed locally on Linux with Rust 1.99.1, and the release build succeeded. They cover real callback correlation, duplicate suppression, late indexing within overlap, pending and failed callbacks, exact `u128` returns and deltas, low-balance boundaries, malformed input, pagination, clock reversal, checkpoint identity, locks and CLI exit codes.

The live read in `evidence/live/` observed five contract events, a SHELL balance of `499797447` raw units, and the public callback with cause hash `2a17f0d428ea010ca4041bf498616b68453db692e2f994948bead62fba6c37dc` and status `0`. The two subsequent live polls in `evidence/watch-two-polls.jsonl` retained that callback and reported zero new events on both polls. The offline replay is in `evidence/offline-report.json`. This is public readback evidence. No transfer was executed for validation.

## SDK references

- [Shellnet account/event API and paging limits](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/docs/network.md#read-accounts-and-events)
- [Owner wallet callback contract](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/examples/wallet/src/lib.rs)
- [Canonical currency entry layout](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/crates/avm-contract-sdk/src/input.rs)
- [Network status qualifications](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/docs/statuses-and-errors.md)

### Compare two saved checkpoints offline

Pass `--previous-checkpoint earlier.json` with `--inspect-checkpoint --state later.json --address FULL_ADDRESS --json`.
Both files must be internally consistent, refer to the same full DApp/account
and reader mode, and be strictly ordered by observation time. JSON includes
exact per-currency raw deltas, changed tracked callback statuses, and the alert
counts from both observations. Missing currencies and untracked callbacks stay
distinct from explicit zero and observed callback absence. Neither file is
modified; no network calls, transaction attribution or finality checks occur.
The latest saved checkpoint still controls the normal inspection exit code.
