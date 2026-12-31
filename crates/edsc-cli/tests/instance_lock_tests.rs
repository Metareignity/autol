#![forbid(unsafe_code)]

use edsc_cli::{acquire_data_dir_lock, InstanceLockError, INSTANCE_LOCK_FILENAME};
use std::path::PathBuf;

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "autol-instance-lock-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn data_dir_lock_is_exclusive_and_releases_on_drop() {
    let dir = unique_dir("excl");
    let lock = acquire_data_dir_lock(&dir, "daemon", Some(8080)).expect("first lock succeeds");
    assert_eq!(lock.path(), dir.join(INSTANCE_LOCK_FILENAME));
    assert_eq!(lock.info().pid, std::process::id());
    assert_eq!(lock.info().role, "daemon");
    assert_eq!(lock.info().port, Some(8080));

    let err = acquire_data_dir_lock(&dir, "mcp", None).expect_err("second lock must fail");
    assert!(
        matches!(err, InstanceLockError::AlreadyLocked { .. }),
        "unexpected error: {}",
        err
    );
    assert!(err.to_string().contains("DATA_DIR_ALREADY_IN_USE"));

    lock.release();

    let reacquired =
        acquire_data_dir_lock(&dir, "mcp", None).expect("lock reacquired after release");
    assert_eq!(reacquired.info().role, "mcp");
    drop(reacquired);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn distinct_data_dirs_lock_independently() {
    let dir_a = unique_dir("a");
    let dir_b = unique_dir("b");

    let _lock_a = acquire_data_dir_lock(&dir_a, "daemon", Some(8081)).expect("lock A succeeds");
    let _lock_b = acquire_data_dir_lock(&dir_b, "daemon", Some(8082)).expect("lock B succeeds");

    drop(_lock_a);
    drop(_lock_b);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
