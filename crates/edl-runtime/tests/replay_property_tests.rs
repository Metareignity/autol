//! Seeded property test: any interleaving of explicit inputs and autonomous dispatch cycles must
//! replay from the WAL to a bit-identical state. Covers transition firing, which the basic replay
//! test (inject/deposit/register only) does not exercise.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalRecord};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");

/// xorshift64*: tiny deterministic generator so the test needs no extra dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn linked_net() -> CyberneticPetriNet {
    let ast = parse_edl(SAAS_EDL).expect("template parses");
    check_ast(&ast).expect("template passes static verification");
    CyberneticPetriNet::link(&ast).expect("template links")
}

#[test]
fn random_operation_sequences_replay_bit_for_bit() {
    let net = linked_net();
    let queues = ["#Feature<BACKLOG>", "#SupportTicket<NEW>", "#ProductSpec<DISCOVERY>"];
    let ledgers = ["$Treasury", "$CloudInfra", "$MarketingBudget"];

    let mut settled_total = 0usize;
    for seed in 1..=12u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut kernel = LiveCloudKernel::new(net.clone(), None);
        let mut clock = 0.0f64;

        for _ in 0..40 {
            match rng.below(9) {
                0 => {
                    let q = queues[rng.below(queues.len() as u64) as usize];
                    let _ = kernel.inject_tokens(q, 1 + rng.below(5));
                }
                1 => {
                    let l = ledgers[rng.below(ledgers.len() as u64) as usize];
                    let _ = kernel.deposit_capital(l, 1 + rng.below(50_000) as i128);
                }
                2 => {
                    let _ = kernel.run_autonomous_cycle(1 + rng.below(4) as usize);
                }
                3 => {
                    clock += 1.0 + rng.below(600) as f64;
                    let _ = kernel.advance_clock(clock);
                }
                4 => {
                    let _ = kernel.apply_operational_burn(1.0 + rng.below(3600) as f64);
                }
                5 => {
                    let _ = kernel.record_revenue(rng.below(20_000) as i128, "evt", true);
                }
                6 => {
                    let _ = kernel.charge_operating_cost("$CloudInfra", rng.below(5_000) as i128, "llm_tokens");
                }
                7 => {
                    let _ = kernel.execute_daily_payroll("$Treasury");
                }
                _ => {
                    let _ = kernel.debit_chargeback("$Treasury", 1 + rng.below(3_000) as i128, "dispute", true);
                }
            }
        }

        settled_total += kernel
            .wal
            .records
            .iter()
            .filter(|r| matches!(r, WalRecord::TransitionSettled { .. }))
            .count();

        let original = kernel.compute_merkle_checkpoint();
        let mut replayed = LiveCloudKernel::new(net.clone(), None);
        for rec in &kernel.wal.records {
            replayed
                .replay_wal_record(rec)
                .unwrap_or_else(|e| panic!("seed {seed}: replay failed on {rec:?}: {e}"));
        }
        let restored = replayed.compute_merkle_checkpoint();

        assert_eq!(restored.place_balances, original.place_balances, "seed {seed}: place balances diverged");
        assert_eq!(restored.register_values, original.register_values, "seed {seed}: registers diverged");
        assert_eq!(
            restored.total_ledger_capital, original.total_ledger_capital,
            "seed {seed}: ledger capital diverged"
        );
        assert_eq!(restored.state_root_hash, original.state_root_hash, "seed {seed}: state root diverged");
        assert_eq!(replayed.vitals, kernel.vitals, "seed {seed}: vitals diverged");
    }
    // Guard against a vacuous pass: the sequences must actually fire transitions.
    assert!(settled_total > 0, "no transition ever settled; the property was not exercised");
}

#[test]
fn identical_inputs_produce_identical_state_roots() {
    let net = linked_net();
    let run = || {
        let mut k = LiveCloudKernel::new(net.clone(), None);
        let _ = k.inject_tokens("#Feature<BACKLOG>", 7);
        let _ = k.deposit_capital("$Treasury", 12_345);
        for i in 1..=5 {
            let _ = k.run_autonomous_cycle(3);
            let _ = k.advance_clock(i as f64 * 300.0);
        }
        k.compute_merkle_checkpoint().state_root_hash
    };
    assert_eq!(run(), run(), "the kernel must be a pure function of its inputs");
}
