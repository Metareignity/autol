use edl_wasm_guard::{WasmConstitutionEngine, WasmDecision};

fn guard() -> WasmConstitutionEngine {
    WasmConstitutionEngine::compile_universal_guard().expect("guard compiles")
}

#[test]
fn permits_spend_that_keeps_balance_at_or_above_floor() {
    let g = guard();
    assert_eq!(g.verify_floor_and_separation(1_000, 400, 600, 1, 2).unwrap(), WasmDecision::Permit);
    assert_eq!(g.verify_floor_and_separation(1_000, 401, 600, 1, 2).unwrap(), WasmDecision::SolvencyFloorBreached);
}

#[test]
fn enforces_separation_of_duties() {
    let g = guard();
    assert_eq!(
        g.verify_floor_and_separation(1_000, 1, 0, 7, 7).unwrap(),
        WasmDecision::AdversarialSeparationViolation
    );
    // Driver id 0 means "no builder"; it never collides.
    assert_eq!(g.verify_floor_and_separation(1_000, 1, 0, 0, 0).unwrap(), WasmDecision::Permit);
}

#[test]
fn compiled_floor_is_applied_by_pre_commit_entrypoint() {
    let g = WasmConstitutionEngine::compile_laws(500).expect("compiles");
    assert_eq!(g.verify_pre_commit(1_000, 500, 1, 2).unwrap(), WasmDecision::Permit);
    assert_eq!(g.verify_pre_commit(1_000, 501, 1, 2).unwrap(), WasmDecision::SolvencyFloorBreached);
}

#[test]
fn i64_subtraction_overflow_cannot_wrap_into_a_permit() {
    let g = guard();
    // -2 - i64::MAX wraps to a large positive value under two's-complement arithmetic.
    assert_eq!(
        g.verify_floor_and_separation(-2, i64::MAX, 0, 1, 2).unwrap(),
        WasmDecision::SolvencyFloorBreached
    );
    assert_eq!(g.verify_pre_commit(-2, i64::MAX, 1, 2).unwrap(), WasmDecision::SolvencyFloorBreached);
    assert_eq!(
        g.verify_floor_and_separation_i128(-2, i64::MAX as i128, 0, 1, 2).unwrap(),
        WasmDecision::SolvencyFloorBreached
    );
}

#[test]
fn negative_spend_is_rejected_on_every_entrypoint() {
    let g = guard();
    assert!(g.verify_floor_and_separation(0, -100, 0, 1, 2).is_err());
    assert!(g.verify_pre_commit(0, -100, 1, 2).is_err());
    assert!(g.verify_floor_and_separation_i128(0, -100, 0, 1, 2).is_err());
}

#[test]
fn i128_path_handles_balances_beyond_i64() {
    let g = guard();
    let huge = i64::MAX as i128 * 4;
    assert_eq!(g.verify_floor_and_separation_i128(huge, huge - 10, 10, 1, 2).unwrap(), WasmDecision::Permit);
    assert_eq!(
        g.verify_floor_and_separation_i128(huge, huge - 9, 10, 1, 2).unwrap(),
        WasmDecision::SolvencyFloorBreached
    );
}

#[test]
fn fuel_exhaustion_and_i128_underflow_trap_cleanly() {
    let g = guard();
    assert!(matches!(
        g.verify_floor_and_separation_with_fuel(1_000, 1, 0, 1, 2, 0),
        Err(edl_wasm_guard::WasmGuardError::Trap(_))
    ));
    assert!(matches!(
        g.verify_floor_and_separation_i128(i128::MIN, 1, 0, 1, 2),
        Err(edl_wasm_guard::WasmGuardError::Trap(_))
    ));
}
