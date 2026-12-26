#![forbid(unsafe_code)]

//! Heuristic design judges for AutoL: graph checklists and scenario scoring (the "gauntlets").
//! They are not formal proofs and never gate compilation; run them on request
//! (`edsc gauntlet ...`, `CompileOptions::require_byzantine_liveness`/`strict_full_perfection`).
//! Model checking lives in `edl-proof`.

pub mod compounding_wrongs;
pub mod extreme_50;
pub mod finance_revops;
pub mod guaranteed_failure_200;
pub mod perfection;
pub mod rogue_100;
pub mod scenario_gauntlet;
pub mod swe_200;
pub mod zero_assumption_100;

pub use compounding_wrongs::{CompoundingReport, CompoundingStepResult, CompoundingWrongsGauntlet};
pub use extreme_50::{
    ExtremeFamily, ExtremeGauntletReport, ExtremeScenarioCase, ExtremeScenarioGauntlet, ExtremeScenarioResult,
};
pub use finance_revops::{
    FinanceRevopsCategory, FinanceRevopsGauntlet, FinanceRevopsReport, FinanceScenarioCase,
    FinanceScenarioResult,
};
pub use guaranteed_failure_200::{
    GuaranteedFailureCase, GuaranteedFailureDomain, GuaranteedFailureGauntlet, GuaranteedFailureReport,
    GuaranteedFailureResult,
};
pub use perfection::{
    PerfectionGauntlet, PerfectionReport, Phase1Result, Phase2Result, Phase3Result, Phase4Result,
    Phase5Result,
};
pub use rogue_100::{
    RogueCategory, RogueGauntletReport, RogueScenarioCase, RogueScenarioGauntlet, RogueScenarioResult,
};
pub use scenario_gauntlet::{
    ScenarioCase, ScenarioCategory, ScenarioGauntlet, ScenarioGauntletReport, ScenarioResult,
};
pub use swe_200::{
    SweCategory, SweGauntletReport, SweScenarioCase, SweScenarioGauntlet, SweScenarioResult,
};
pub use zero_assumption_100::{
    BrutalScenarioCase, BrutalScenarioResult, BrutalVector, ZeroAssumptionGauntlet, ZeroAssumptionReport,
};
