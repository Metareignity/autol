//! WAL integrity: crash damage is repaired on disk (never only in memory), and damage that could
//! hide a real event fails closed until a steward repairs it explicitly.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{salvage_wal, scan_wal, LiveCloudKernel, WalJournal, WalRecord};
use std::io::Write;
use std::path::{Path, PathBuf};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");

fn rec(seq: u64, id: &str) -> String {
    format!(r#"{{"IngressEventRecorded":{{"seq":{seq},"event_id":"{id}","timestamp_sec":{seq}}}}}"#)
}

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(SAAS_EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wal_integrity_{}_{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn append_raw(path: &Path, bytes: &[u8]) {
    std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(bytes).unwrap();
}

#[test]
fn clean_wal_scans_without_changes() {
    let wal = format!("{}\n{}\n", rec(1, "a"), rec(2, "b"));
    let scan = scan_wal(wal.as_bytes()).unwrap();
    assert_eq!(scan.records.len(), 2);
    assert!(!scan.needs_rewrite());
}

#[test]
fn zero_filled_regions_and_a_torn_tail_are_dropped() {
    let mut wal = format!("{}\n", rec(1, "a")).into_bytes();
    wal.extend_from_slice(&[0u8; 64]);
    wal.extend_from_slice(format!("\n{}\n", rec(2, "b")).as_bytes());
    wal.extend_from_slice(br#"{"IngressEventRecorded":{"seq":3,"ev"#);
    wal.extend_from_slice(&[0u8; 16]);
    let scan = scan_wal(&wal).unwrap();
    assert_eq!(scan.records.len(), 2);
    assert_eq!(scan.nul_bytes_dropped, 80);
    assert!(scan.torn_tail_discarded);
    assert!(scan.needs_rewrite());
}

#[test]
fn malformed_record_followed_by_valid_ones_fails_closed() {
    let wal = format!("{}\n{{\"Ingress\n{}\n", rec(1, "a"), rec(3, "c"));
    let err = scan_wal(wal.as_bytes()).unwrap_err();
    assert_eq!(err.line, 2);
    assert!(err.to_string().contains("wal-repair"));
    let (salvaged, dropped) = salvage_wal(wal.as_bytes());
    assert_eq!(salvaged.records.len(), 2);
    assert_eq!(dropped, vec![2]);
}

/// The staging failure: a crash left a torn record, recovery skipped it only in memory, the next
/// run appended after it, and every later boot failed. Recovery must now repair the file itself.
#[test]
fn torn_write_is_repaired_on_disk_so_later_runs_keep_booting() {
    let d = dir("staging");
    let wal_path = d.join("kernel.wal");

    let mut first = kernel();
    first.wal = WalJournal::with_disk_persistence(wal_path.clone());
    first.inject_tokens("#Feature<BACKLOG>", 3).unwrap();
    first.deposit_capital("$Treasury", 1_000).unwrap();
    let expected = first.compute_merkle_checkpoint().state_root_hash;

    // Crash mid-append: zero-filled region plus a partial record at EOF.
    append_raw(&wal_path, &[0u8; 32]);
    append_raw(&wal_path, br#"{"TokenInjected":{"seq":99,"pla"#);

    let recovered = kernel().recover_from_disk(None, Some(&wal_path)).expect("first reboot recovers");
    assert_eq!(recovered.compute_merkle_checkpoint().state_root_hash, expected);
    let on_disk = std::fs::read(&wal_path).unwrap();
    assert!(!on_disk.contains(&0), "zero bytes removed from disk");
    assert!(scan_wal(&on_disk).is_ok_and(|s| !s.needs_rewrite()), "file is clean after repair");
    assert!(d.join("kernel.wal.corrupt-1").exists(), "damaged original kept for forensics");

    // The next run appends normally, crashes again, and must still boot.
    let mut second = recovered;
    second.wal.persist_to(wal_path.clone());
    second.inject_tokens("#Feature<BACKLOG>", 2).unwrap();
    let expected_second = second.compute_merkle_checkpoint().state_root_hash;
    append_raw(&wal_path, br#"{"TokenInj"#);
    let again = kernel().recover_from_disk(None, Some(&wal_path)).expect("later reboot recovers");
    assert_eq!(again.compute_merkle_checkpoint().state_root_hash, expected_second);
    assert!(d.join("kernel.wal.corrupt-2").exists(), "earlier evidence is never overwritten");
}

#[test]
fn mid_file_damage_refuses_to_boot_without_steward_repair() {
    let d = dir("midfile");
    let wal_path = d.join("kernel.wal");
    std::fs::write(&wal_path, format!("{}\n{{\"Ingre\n{}\n", rec(1, "a"), rec(2, "b"))).unwrap();
    let err = kernel().recover_from_disk(None, Some(&wal_path)).expect_err("fails closed");
    assert!(err.to_string().contains("Invalid WAL line 2"), "{err}");
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "nothing rewritten or quarantined automatically");
}

/// Work done after a restart must survive the next restart: the sequence counter continues from
/// the checkpoint, so replay does not skip post-restart records as "already checkpointed".
#[test]
fn work_after_a_restart_survives_the_next_restart() {
    let d = dir("checkpoint_seq");
    let (wal_path, cp_path) = (d.join("kernel.wal"), d.join("checkpoint_latest.json"));

    let mut first = kernel();
    first.wal = WalJournal::with_disk_persistence(wal_path.clone());
    for _ in 0..5 {
        first.inject_tokens("#Feature<BACKLOG>", 1).unwrap();
    }
    std::fs::write(&cp_path, serde_json::to_string(&first.compute_merkle_checkpoint()).unwrap()).unwrap();
    first.wal.truncate();

    // Restart #1, then new work.
    let mut second = kernel().recover_from_disk(Some(&cp_path), Some(&wal_path)).unwrap();
    second.wal.persist_to(wal_path.clone());
    second.inject_tokens("#SupportTicket<NEW>", 7).unwrap();
    let expected = second.compute_merkle_checkpoint().state_root_hash;

    // Restart #2 must still contain the 7 tickets.
    let third = kernel().recover_from_disk(Some(&cp_path), Some(&wal_path)).unwrap();
    assert_eq!(third.compute_merkle_checkpoint().state_root_hash, expected, "post-restart work was dropped");
}

#[test]
fn wal_surfaces_persistence_errors_instead_of_dropping_them() {
    let d = dir("persistence_error");
    // Using an existing directory path as the WAL file guarantees open() fails deterministically.
    let bad_wal = WalJournal::with_disk_persistence(d.clone());
    assert!(!bad_wal.is_healthy());
    assert!(
        bad_wal.persistence_error().is_some_and(|e| e.contains("WAL_OPEN_FAILED")),
        "expected WAL_OPEN_FAILED, got {:?}",
        bad_wal.persistence_error()
    );

    let good_path = d.join("ok.wal");
    let mut good_wal = WalJournal::with_disk_persistence(good_path);
    assert!(good_wal.is_healthy());
    let mut k = kernel();
    k.wal = good_wal;
    k.inject_tokens("#Feature<BACKLOG>", 1).unwrap();
    good_wal = k.wal;
    assert!(good_wal.is_healthy());
    assert!(good_wal.persistence_error().is_none());
}

#[test]
fn append_batch_group_commits_and_replays_sequentially() {
    let d = dir("group_commit");
    let wal_path = d.join("batch.wal");
    let mut wal = WalJournal::with_disk_persistence(wal_path.clone());
    let batch: Vec<WalRecord> = (0..50)
        .map(|i| WalRecord::TokenInjected {
            seq: 0,
            place: 0,
            count: 1,
            timestamp_sec: 100 + i,
        })
        .collect();
    let seqs = wal.append_batch(batch);
    assert_eq!(seqs.len(), 50);
    assert_eq!(seqs[0], 1);
    assert_eq!(seqs[49], 50);
    assert!(wal.is_healthy());
    let raw = std::fs::read_to_string(&wal_path).expect("read batch wal");
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 50);
    assert_eq!(wal.records.len(), 50);
}
