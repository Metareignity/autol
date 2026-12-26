//! Bounded exhaustive model check of the production selection step (`step_weights`) against
//! the invariants of `specs/tla/Selection.tla`: for every weight vector on a grid, every
//! dominance pattern, every challenger pattern, with and without money, one step keeps the
//! total, never empties the niche, stops only dominated variants, never raises a dominated
//! variant nor lowers a non-dominated one without money, and moves a dominated variant by
//! at most one step. Iterating to a fixed point always converges, with every dominated
//! variant stopped.

use edl_runtime::selection::{step_weights, StepInput, WEIGHT_TOTAL};

const RATE: u32 = 20;
const STOP: u32 = 20;
const GRID: u32 = 50;

fn vectors(n: usize) -> Vec<Vec<u32>> {
    let steps = WEIGHT_TOTAL / GRID;
    let mut out = Vec::new();
    fn rec(n: usize, left: u32, cur: &mut Vec<u32>, out: &mut Vec<Vec<u32>>) {
        if n == 1 {
            cur.push(left);
            out.push(cur.clone());
            cur.pop();
            return;
        }
        for x in 0..=left {
            cur.push(x);
            rec(n - 1, left - x, cur, out);
            cur.pop();
        }
    }
    rec(n, steps, &mut Vec::new(), &mut out);
    out.into_iter().map(|v| v.into_iter().map(|x| x * GRID).collect()).collect()
}

fn inputs(w: &[u32], dominated: u32, challenger: u32, margins: &[i128]) -> Vec<StepInput> {
    w.iter()
        .enumerate()
        .map(|(i, &weight)| StepInput {
            name: format!("v{i}"),
            weight,
            dominated: dominated >> i & 1 == 1,
            challenger: challenger >> i & 1 == 1,
            margin: margins[i],
        })
        .collect()
}

#[test]
fn one_step_keeps_every_invariant_on_bounded_models() {
    let mut states = 0u64;
    for n in 2..=3usize {
        let margins: Vec<i128> = (0..n as i128).map(|i| i * 7 - 3).collect();
        for w in vectors(n) {
            // Only routable variants enter a step (stopped ones are outside the routing).
            if w.contains(&0) {
                continue;
            }
            for dominated in 0..(1u32 << n) {
                if dominated == (1 << n) - 1 {
                    continue; // dominance is a strict order: someone is undominated
                }
                for challenger in 0..(1u32 << n) {
                    for has_money in [false, true] {
                        states += 1;
                        let ins = inputs(&w, dominated, challenger, &margins);
                        let next: Vec<u32> = step_weights(&ins, 10, RATE, STOP, has_money).into_iter().map(|(_, x)| x).collect();
                        let ctx = format!("w={w:?} dom={dominated:b} ch={challenger:b} money={has_money} -> {next:?}");
                        assert_eq!(next.iter().sum::<u32>(), WEIGHT_TOTAL, "TotalConserved: {ctx}");
                        assert!(next.iter().any(|&x| x > 0), "NicheNeverEmpty: {ctx}");
                        for (i, inp) in ins.iter().enumerate() {
                            let cur = w[i];
                            if next[i] == 0 {
                                assert!(inp.dominated, "OnlyDominatedStop: {ctx}");
                            }
                            if inp.dominated {
                                assert!(next[i] <= cur, "a dominated variant never grows: {ctx}");
                                let one_step = cur - (cur * RATE / 100).max(1);
                                assert!(next[i] == 0 || next[i] >= one_step.saturating_sub(1), "NoJump: {ctx}");
                            } else if !has_money && dominated != 0 {
                                assert!(next[i] >= cur, "an undominated variant never shrinks without money: {ctx}");
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(states > 1000, "explored {states} states");
}

#[test]
fn iterating_converges_with_dominated_variants_stopped() {
    for w in vectors(3).into_iter().filter(|w| !w.contains(&0)) {
        for dominated in 1..7u32 {
            let mut cur = w.clone();
            let mut steps = 0;
            loop {
                let live: Vec<usize> = (0..3).filter(|&i| cur[i] > 0).collect();
                let ins: Vec<StepInput> = live
                    .iter()
                    .map(|&i| StepInput { name: format!("v{i}"), weight: cur[i], dominated: dominated >> i & 1 == 1, challenger: false, margin: 0 })
                    .collect();
                if ins.iter().all(|x| !x.dominated) || ins.len() < 2 {
                    break;
                }
                let next = step_weights(&ins, 10, RATE, STOP, false);
                let mut changed = false;
                for (&i, (_, x)) in live.iter().zip(next) {
                    changed |= cur[i] != x;
                    cur[i] = x;
                }
                steps += 1;
                assert!(changed && steps < 60, "converges: w={w:?} dom={dominated:b} at {cur:?}");
            }
            for i in 0..3 {
                if dominated >> i & 1 == 1 && (0..3).any(|j| dominated >> j & 1 == 0) {
                    assert_eq!(cur[i], 0, "dominated variant stopped: w={w:?} dom={dominated:b} -> {cur:?}");
                }
            }
        }
    }
}
