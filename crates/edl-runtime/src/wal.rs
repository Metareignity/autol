use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

/// A WAL whose damage cannot be repaired automatically: a malformed record followed by valid
/// ones may be a lost real event, so recovery fails closed and a steward must decide.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Invalid WAL line {line}: {reason} (valid records follow it; run `edsc wal-repair` to quarantine and repair)")]
pub struct WalCorruption {
    pub line: usize,
    pub reason: String,
}

/// Outcome of scanning raw WAL bytes for recovery.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WalScan {
    pub records: Vec<WalRecord>,
    /// Exact text of every valid record, in order, for rewriting a clean WAL.
    pub valid_lines: Vec<String>,
    /// Zero bytes removed: a crash after a size update but before the data reached disk leaves
    /// zero-filled regions, and a zero byte is never part of a valid record.
    pub nul_bytes_dropped: usize,
    /// The final record was incomplete (crash mid-append) and was discarded.
    pub torn_tail_discarded: bool,
}

impl WalScan {
    /// True when the file on disk differs from `valid_lines` and should be rewritten.
    pub fn needs_rewrite(&self) -> bool {
        self.nul_bytes_dropped > 0 || self.torn_tail_discarded
    }
}

/// Scans WAL bytes. Zero bytes are dropped and an incomplete final record is discarded; a
/// malformed record followed by valid ones fails closed with [`WalCorruption`].
pub fn scan_wal(bytes: &[u8]) -> Result<WalScan, WalCorruption> {
    let mut scan = WalScan::default();
    let lines: Vec<String> = bytes
        .split(|b| *b == b'\n')
        .map(|raw| {
            let kept: Vec<u8> = raw.iter().copied().filter(|b| *b != 0).collect();
            scan.nul_bytes_dropped += raw.len() - kept.len();
            String::from_utf8_lossy(&kept).trim().to_string()
        })
        .collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<WalRecord>(line) {
            Ok(record) => {
                scan.records.push(record);
                scan.valid_lines.push(line.clone());
            }
            Err(_) if lines[idx + 1..].iter().all(|l| l.is_empty()) => {
                scan.torn_tail_discarded = true;
                break;
            }
            Err(e) => return Err(WalCorruption { line: idx + 1, reason: e.to_string() }),
        }
    }
    Ok(scan)
}

/// First unused `<wal>.corrupt-N` beside the WAL (deterministic, never overwrites evidence).
pub fn quarantine_path(wal: &std::path::Path) -> PathBuf {
    let name = wal.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "kernel.wal".into());
    (1u32..)
        .map(|n| wal.with_file_name(format!("{name}.corrupt-{n}")))
        .find(|p| !p.exists())
        .unwrap_or_else(|| wal.with_file_name(format!("{name}.corrupt")))
}

/// Explicit steward repair: keeps every valid record and drops every malformed line. Used only
/// by `edsc wal-repair` after the original file has been quarantined, never automatically.
pub fn salvage_wal(bytes: &[u8]) -> (WalScan, Vec<usize>) {
    let mut scan = WalScan::default();
    let mut dropped = Vec::new();
    for (idx, raw) in bytes.split(|b| *b == b'\n').enumerate() {
        let kept: Vec<u8> = raw.iter().copied().filter(|b| *b != 0).collect();
        scan.nul_bytes_dropped += raw.len() - kept.len();
        let line = String::from_utf8_lossy(&kept).trim().to_string();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<WalRecord>(&line) {
            Ok(record) => {
                scan.records.push(record);
                scan.valid_lines.push(line);
            }
            Err(_) => dropped.push(idx + 1),
        }
    }
    (scan, dropped)
}

/// How strongly a cost is proven, weakest first: an internal estimate, the supplier's metered
/// usage, the supplier's invoice, cash that actually left (bank, card or processor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceGrade {
    Estimated,
    Metered,
    Invoiced,
    Paid,
}

/// The evidence behind a booked cost: its grade, the supplier and the external reference (an
/// invoice number, a usage statement id, a bank line). A reference is charged once.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CostEvidence {
    pub grade: EvidenceGrade,
    pub reference: String,
    pub supplier: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WalRecord {
    TokenLocked {
        seq: u64,
        transition_id: u32,
        source_place: u32,
        spends: Vec<(u32, i128)>,
        timestamp_sec: u64,
    },
    TransitionSettled {
        seq: u64,
        transition_id: u32,
        passed: bool,
        dest_place: Option<u32>,
        settles: Vec<(u32, u32, i128)>,
        timestamp_sec: u64,
    },
    DispatchAborted {
        seq: u64,
        transition_id: u32,
        source_place: u32,
        spends: Vec<(u32, i128)>,
        timestamp_sec: u64,
    },
    ControllerAdjusted {
        seq: u64,
        controller_id: u32,
        register_id: u32,
        new_value: i128,
        timestamp_sec: u64,
    },
    OperationalBurnApplied {
        seq: u64,
        dt_sec: f64,
        #[serde(default)]
        burns: Vec<(u32, i128)>,
        timestamp_sec: u64,
    },
    CapitalDeposited {
        seq: u64,
        ledger: u32,
        amount: i128,
        timestamp_sec: u64,
        #[serde(default)]
        source: crate::vitals::CapitalSource,
    },
    TokenInjected {
        seq: u64,
        place: u32,
        count: u64,
        timestamp_sec: u64,
    },
    StewardRevoked {
        seq: u64,
        actor_name: String,
        timestamp_sec: u64,
    },
    /// An independent review of a passed submission (maker and reviewer are different actors on
    /// different drivers); payout follows only an approval.
    ReviewRecorded {
        seq: u64,
        transition_id: u32,
        maker: String,
        reviewer: String,
        approved: bool,
        timestamp_sec: u64,
    },
    /// A declared schedule reached period `period` (`injected`: a token was placed; the first
    /// observation only records the baseline).
    ScheduleFired {
        seq: u64,
        place: u32,
        period: u64,
        injected: bool,
        timestamp_sec: u64,
    },
    /// A conduct event for an actor of any kind (`lease_expired`, `rejected_by_review`).
    ConductRecorded {
        seq: u64,
        actor: String,
        kind: String,
        timestamp_sec: u64,
    },
    /// A steward seat's verified approval of a governed action (`recall:<actor>`,
    /// `design:<sha256>`); a quorum of independent seats unlocks the action.
    QuorumApproval {
        seq: u64,
        action: String,
        seat: String,
        timestamp_sec: u64,
    },
    DecisionCardExecuted {
        seq: u64,
        card_id: String,
        timestamp_sec: u64,
        /// The card's expiry: once past it the card is refused anyway, so its id can be forgotten.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_sec: Option<u64>,
    },
    IngressEventRecorded {
        seq: u64,
        event_id: String,
        timestamp_sec: u64,
    },
    /// Workforce payroll deducted from a ledger.
    PayrollPaid {
        seq: u64,
        ledger: u32,
        amount: i128,
        timestamp_sec: u64,
        /// Wages of seats that serve niche variants, per variant (`niche::variant`, amount).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attribution: Vec<(String, i128)>,
    },
    /// Accounting-only record of revenue from an external payment event. Balances move through
    /// the accompanying deposit or settlement; this record feeds the vitals ledger.
    RevenueRecognized {
        seq: u64,
        amount: i128,
        source_event: String,
        timestamp_sec: u64,
        /// False for test-mode/simulated payments (Stripe `livemode: false`).
        #[serde(default = "live_default")]
        live: bool,
        /// Niche variant (`niche::variant`) whose work earned this revenue, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attribution: Option<String>,
    },
    /// A metered operating cost (LLM tokens, tool execution) charged to a ledger.
    OperatingCostCharged {
        seq: u64,
        ledger: u32,
        amount: i128,
        category: String,
        timestamp_sec: u64,
        /// Niche variant (`niche::variant`) whose work incurred this cost, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attribution: Option<String>,
        /// What proves this cost (none: an internal estimate).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<CostEvidence>,
    },
    /// Later evidence for an already booked cost reference: a higher grade upgrades it; a
    /// different amount marks it disputed. Never moves money.
    CostEvidenced {
        seq: u64,
        reference: String,
        grade: EvidenceGrade,
        amount: i128,
        disputed: bool,
        timestamp_sec: u64,
    },
    /// A cost reference handed to the enterprise's own workflows (unproven by payment in time,
    /// or disputed).
    CostExceptionRaised {
        seq: u64,
        reference: String,
        reason: String,
        timestamp_sec: u64,
    },
    /// A customer chargeback debited from a ledger; reverses previously recognized revenue.
    ChargebackDebited {
        seq: u64,
        ledger: u32,
        amount: i128,
        source_event: String,
        timestamp_sec: u64,
        #[serde(default = "live_default")]
        live: bool,
    },
    /// Capacity drawn from a non-cash resource ledger (e.g. one AI CLI call from `$AiCapacity_codex`).
    ResourceConsumed {
        seq: u64,
        ledger: u32,
        resource: String,
        amount: i128,
        timestamp_sec: u64,
        /// The variant (`niche::variant`) the consumption served, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attribution: Option<String>,
    },
    /// Capacity restored to a resource ledger (e.g. a daily subscription quota refill).
    ResourceReplenished {
        seq: u64,
        ledger: u32,
        resource: String,
        amount: i128,
        timestamp_sec: u64,
    },
    /// Erase cycle: finished-work tokens removed from a terminal state (no outgoing transition).
    /// Journaled so replay reproduces the marking; ledgers can never be retired.
    TokensRetired {
        seq: u64,
        place: u32,
        count: u64,
        timestamp_sec: u64,
    },
    /// Selection changed a variant's share of its niche's work (overrides the design weight).
    VariantWeightSet {
        seq: u64,
        niche: String,
        variant: String,
        weight: u32,
        timestamp_sec: u64,
    },
    /// An unplanned manual state edit by a human operator (not a defined decision point).
    HumanIntervention {
        seq: u64,
        kind: String,
        timestamp_sec: u64,
    },
}

fn live_default() -> bool {
    true
}

impl WalRecord {
    /// Returns the monotonic sequence number carried by this WAL record.
    pub fn seq(&self) -> u64 {
        match self {
            WalRecord::TokenLocked { seq, .. }
            | WalRecord::TransitionSettled { seq, .. }
            | WalRecord::DispatchAborted { seq, .. }
            | WalRecord::ControllerAdjusted { seq, .. }
            | WalRecord::OperationalBurnApplied { seq, .. }
            | WalRecord::CapitalDeposited { seq, .. }
            | WalRecord::TokenInjected { seq, .. }
            | WalRecord::StewardRevoked { seq, .. }
            | WalRecord::QuorumApproval { seq, .. }
            | WalRecord::ReviewRecorded { seq, .. }
            | WalRecord::ConductRecorded { seq, .. }
            | WalRecord::ScheduleFired { seq, .. }
            | WalRecord::DecisionCardExecuted { seq, .. }
            | WalRecord::IngressEventRecorded { seq, .. }
            | WalRecord::PayrollPaid { seq, .. }
            | WalRecord::RevenueRecognized { seq, .. }
            | WalRecord::HumanIntervention { seq, .. }
            | WalRecord::ChargebackDebited { seq, .. }
            | WalRecord::OperatingCostCharged { seq, .. }
            | WalRecord::ResourceConsumed { seq, .. }
            | WalRecord::CostEvidenced { seq, .. }
            | WalRecord::CostExceptionRaised { seq, .. }
            | WalRecord::ResourceReplenished { seq, .. }
            | WalRecord::TokensRetired { seq, .. }
            | WalRecord::VariantWeightSet { seq, .. } => *seq,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct WalJournal {
    pub records: Vec<WalRecord>,
    pub next_seq: u64,
    pub disk_path: Option<PathBuf>,
    #[serde(skip)]
    pub file_handle: Option<std::fs::File>,
    /// Populated when a disk open, write, or `sync_data`/`sync_all` fails so `/readyz` can
    /// fail closed (`503 WAL_DEGRADED`) instead of silently dropping durability errors.
    #[serde(skip)]
    pub last_persistence_error: Option<String>,
}

impl Clone for WalJournal {
    fn clone(&self) -> Self {
        Self {
            records: self.records.clone(),
            next_seq: self.next_seq,
            disk_path: self.disk_path.clone(),
            file_handle: self.file_handle.as_ref().and_then(|f| f.try_clone().ok()),
            last_persistence_error: self.last_persistence_error.clone(),
        }
    }
}

impl WalJournal {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            next_seq: 1,
            disk_path: None,
            file_handle: None,
            last_persistence_error: None,
        }
    }

    pub fn with_disk_persistence(disk_path: PathBuf) -> Self {
        let (file_handle, last_persistence_error) = match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&disk_path)
        {
            Ok(f) => (Some(f), None),
            Err(e) => (None, Some(format!("WAL_OPEN_FAILED({}): {}", disk_path.display(), e))),
        };
        Self {
            records: Vec::new(),
            next_seq: 1,
            disk_path: Some(disk_path),
            file_handle,
            last_persistence_error,
        }
    }

    /// Returns `false` if the most recent WAL open, write, or fsync failed.
    pub fn is_healthy(&self) -> bool {
        self.last_persistence_error.is_none()
    }

    /// Returns the most recent WAL persistence error message, if any.
    pub fn persistence_error(&self) -> Option<&str> {
        self.last_persistence_error.as_deref()
    }

    /// Starts persisting to `disk_path` while keeping the sequence counter. Use this after
    /// recovery: a fresh journal would restart at seq 1, and replay skips records whose seq is
    /// at or below the last checkpoint, silently losing everything written after a restart.
    pub fn persist_to(&mut self, disk_path: PathBuf) {
        match OpenOptions::new().create(true).append(true).open(&disk_path) {
            Ok(f) => {
                self.file_handle = Some(f);
                self.last_persistence_error = None;
            }
            Err(e) => {
                self.file_handle = None;
                self.last_persistence_error =
                    Some(format!("WAL_OPEN_FAILED({}): {}", disk_path.display(), e));
            }
        }
        self.disk_path = Some(disk_path);
    }

    fn persist_record(&mut self, record: &WalRecord) {
        if let Some(ref path) = self.disk_path {
            if self.file_handle.is_none() {
                match OpenOptions::new().create(true).append(true).open(path) {
                    Ok(f) => self.file_handle = Some(f),
                    Err(e) => {
                        self.last_persistence_error =
                            Some(format!("WAL_OPEN_FAILED({}): {}", path.display(), e));
                        return;
                    }
                }
            }
            let line = match serde_json::to_string(record) {
                Ok(l) => l,
                Err(e) => {
                    self.last_persistence_error = Some(format!("WAL_ENCODE_FAILED: {}", e));
                    return;
                }
            };
            if let Some(ref mut file) = self.file_handle {
                if let Err(e) = writeln!(file, "{}", line) {
                    self.last_persistence_error = Some(format!("WAL_WRITE_FAILED: {}", e));
                    return;
                }
                if let Err(e) = file.sync_data() {
                    self.last_persistence_error = Some(format!("WAL_FSYNC_FAILED: {}", e));
                    return;
                }
                self.last_persistence_error = None;
            }
        }
    }

    fn assign_seq(record: &mut WalRecord, seq: u64) {
        match record {
            WalRecord::TokenLocked { seq: s, .. }
            | WalRecord::TransitionSettled { seq: s, .. }
            | WalRecord::DispatchAborted { seq: s, .. }
            | WalRecord::ControllerAdjusted { seq: s, .. }
            | WalRecord::OperationalBurnApplied { seq: s, .. }
            | WalRecord::CapitalDeposited { seq: s, .. }
            | WalRecord::TokenInjected { seq: s, .. }
            | WalRecord::StewardRevoked { seq: s, .. }
            | WalRecord::QuorumApproval { seq: s, .. }
            | WalRecord::ReviewRecorded { seq: s, .. }
            | WalRecord::ConductRecorded { seq: s, .. }
            | WalRecord::ScheduleFired { seq: s, .. }
            | WalRecord::DecisionCardExecuted { seq: s, .. }
            | WalRecord::IngressEventRecorded { seq: s, .. }
            | WalRecord::PayrollPaid { seq: s, .. }
            | WalRecord::RevenueRecognized { seq: s, .. }
            | WalRecord::HumanIntervention { seq: s, .. }
            | WalRecord::ChargebackDebited { seq: s, .. }
            | WalRecord::OperatingCostCharged { seq: s, .. }
            | WalRecord::ResourceConsumed { seq: s, .. }
            | WalRecord::CostEvidenced { seq: s, .. }
            | WalRecord::CostExceptionRaised { seq: s, .. }
            | WalRecord::ResourceReplenished { seq: s, .. }
            | WalRecord::TokensRetired { seq: s, .. }
            | WalRecord::VariantWeightSet { seq: s, .. } => *s = seq,
        }
    }

    pub fn append(&mut self, mut record: WalRecord) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        Self::assign_seq(&mut record, seq);

        // High-performance persistent fsync without re-opening file descriptor inside critical section
        self.persist_record(&record);
        self.records.push(record);
        seq
    }

    /// Group-commit: writes all `records` sequentially and issues a single `sync_data()` for
    /// the entire batch, cutting per-record fsync latency by 10x-50x while keeping durability.
    pub fn append_batch(&mut self, mut records: Vec<WalRecord>) -> Vec<u64> {
        if records.is_empty() {
            return Vec::new();
        }
        let mut seqs = Vec::with_capacity(records.len());
        for record in &mut records {
            let seq = self.next_seq;
            self.next_seq += 1;
            Self::assign_seq(record, seq);
            seqs.push(seq);
        }
        if let Some(ref path) = self.disk_path {
            if self.file_handle.is_none() {
                match OpenOptions::new().create(true).append(true).open(path) {
                    Ok(f) => self.file_handle = Some(f),
                    Err(e) => {
                        self.last_persistence_error =
                            Some(format!("WAL_OPEN_FAILED({}): {}", path.display(), e));
                        self.records.extend(records);
                        return seqs;
                    }
                }
            }
            if let Some(ref mut file) = self.file_handle {
                let mut buf = Vec::with_capacity(records.len() * 192);
                let mut encode_err = None;
                for record in &records {
                    match serde_json::to_vec(record) {
                        Ok(bytes) => {
                            buf.extend_from_slice(&bytes);
                            buf.push(b'\n');
                        }
                        Err(e) => {
                            encode_err = Some(format!("WAL_ENCODE_FAILED: {}", e));
                            break;
                        }
                    }
                }
                if let Some(err) = encode_err {
                    self.last_persistence_error = Some(err);
                } else if let Err(e) = file.write_all(&buf) {
                    self.last_persistence_error = Some(format!("WAL_WRITE_FAILED: {}", e));
                } else if let Err(e) = file.sync_data() {
                    self.last_persistence_error = Some(format!("WAL_FSYNC_FAILED: {}", e));
                } else {
                    self.last_persistence_error = None;
                }
            }
        }
        self.records.extend(records);
        seqs
    }

    /// Appends an already-sequenced WAL record replicated from the cluster leader without
    /// renumbering `seq`, skipping duplicates already present at or below the tail record.
    pub fn append_replicated(&mut self, record: &WalRecord) {
        let seq = record.seq();
        if self.records.last().is_some_and(|r| seq <= r.seq()) {
            return;
        }
        if seq >= self.next_seq {
            self.next_seq = seq + 1;
        }
        self.persist_record(record);
        self.records.push(record.clone());
    }

    /// Atomically replaces the WAL file with `lines` via `edl_storage::write_atomic`.
    pub fn rewrite_file(path: &std::path::Path, lines: &[String]) -> std::io::Result<()> {
        let mut buf = String::new();
        for line in lines {
            buf.push_str(line);
            buf.push('\n');
        }
        edl_storage::write_atomic(path, buf.as_bytes()).map_err(|e| std::io::Error::other(e.to_string()))
    }

    pub fn truncate(&mut self) {
        self.records.clear();
        self.file_handle = None;
        if let Some(ref path) = self.disk_path {
            match std::fs::File::create(path) {
                Ok(file) => {
                    if let Err(e) = file.sync_all() {
                        self.last_persistence_error =
                            Some(format!("WAL_TRUNCATE_FSYNC_FAILED: {}", e));
                        return;
                    }
                    match OpenOptions::new().create(true).append(true).open(path) {
                        Ok(fh) => {
                            self.file_handle = Some(fh);
                            self.last_persistence_error = None;
                        }
                        Err(e) => {
                            self.last_persistence_error =
                                Some(format!("WAL_REOPEN_FAILED({}): {}", path.display(), e));
                        }
                    }
                }
                Err(e) => {
                    self.last_persistence_error =
                        Some(format!("WAL_TRUNCATE_FAILED({}): {}", path.display(), e));
                }
            }
        }
    }
}

/// Optional checkpoint JSON and scanned WAL records loaded from disk outside the kernel core.
#[derive(Debug, Default)]
pub struct RecoveryInputs {
    pub checkpoint: Option<crate::migrate::MerkleCheckpoint>,
    pub wal_records: Vec<WalRecord>,
}

/// Loads an optional checkpoint and WAL from disk, quarantining and repairing torn tails or
/// zero-filled regions before returning the validated record stream.
pub fn load_recovery_inputs(
    checkpoint_path: Option<&std::path::Path>,
    wal_path: Option<&std::path::Path>,
) -> Result<RecoveryInputs, crate::RuntimeError> {
    load_recovery_inputs_inner(checkpoint_path, wal_path).map_err(crate::RuntimeError::Domain)
}

fn load_recovery_inputs_inner(
    checkpoint_path: Option<&std::path::Path>,
    wal_path: Option<&std::path::Path>,
) -> Result<RecoveryInputs, String> {
    let mut out = RecoveryInputs::default();

    if let Some(cp_p) = checkpoint_path {
        if cp_p.exists() {
            let cp_str = std::fs::read_to_string(cp_p)
                .map_err(|e| format!("Failed to read checkpoint: {}", e))?;
            let cp: crate::migrate::MerkleCheckpoint = serde_json::from_str(&cp_str)
                .map_err(|e| format!("Invalid checkpoint JSON: {}", e))?;
            out.checkpoint = Some(cp);
        }
    }

    if let Some(w_p) = wal_path {
        if w_p.exists() {
            let bytes = std::fs::read(w_p).map_err(|e| format!("Failed to read WAL: {}", e))?;
            let scan = scan_wal(&bytes).map_err(|e| e.to_string())?;
            if scan.needs_rewrite() {
                // Keep the damaged original for forensics, then rewrite the WAL with only valid
                // records so later appends never land behind a torn record.
                let quarantine = quarantine_path(w_p);
                std::fs::copy(w_p, &quarantine)
                    .map_err(|e| format!("Failed to quarantine damaged WAL: {}", e))?;
                WalJournal::rewrite_file(w_p, &scan.valid_lines)
                    .map_err(|e| format!("Failed to rewrite repaired WAL: {}", e))?;
                eprintln!(
                    "[WAL RECOVERY] Repaired WAL: dropped {} zero bytes{}; kept {} records; original kept at {}",
                    scan.nul_bytes_dropped,
                    if scan.torn_tail_discarded { ", discarded incomplete final record" } else { "" },
                    scan.valid_lines.len(),
                    quarantine.display()
                );
            }
            out.wal_records = scan.records;
        }
    }

    Ok(out)
}
