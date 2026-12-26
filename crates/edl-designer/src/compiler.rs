use crate::error::DesignError;
use crate::evolution::{
    AnomalyDiagnosticInput, MorphogenesisPlan, OrganismCapabilityRequest, PatchSynthesisBackend,
    WorkflowCanaryReport, WorkflowEvolutionEngine, WorkflowProposalRequest,
    WorkflowSynthesizeRequest,
};
use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_ir::PlaceKind;
use edl_kernel::run_cybernetic_monte_carlo;
use edl_linker::{
    sha256_hex, ActorCapabilitySpec, BundleSealInput, CyberneticPetriNet, ProofAttestation,
    VerifiedEnterpriseBundle,
};
use edl_parser::parse_edl;
use edl_judges::PerfectionGauntlet;
use edl_proof::StateSpaceModelChecker;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

/// Configuration controlling Designer compilation, formal proofs, and canary simulation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompileOptions {
    #[serde(default)]
    pub base_topology_hash: Option<String>,
    #[serde(default)]
    pub created_at_sec: u64,
    #[serde(default)]
    pub require_byzantine_liveness: bool,
    #[serde(default)]
    pub strict_full_perfection: bool,
    #[serde(default = "default_perfection_timelines")]
    pub perfection_timelines: u64,
    #[serde(default = "default_monte_carlo_runs")]
    pub monte_carlo_runs: usize,
    #[serde(default = "default_monte_carlo_horizon")]
    pub monte_carlo_horizon_sec: f64,
    #[serde(default = "default_max_bfs_states")]
    pub max_bfs_states: usize,
    #[serde(default = "default_max_bfs_depth")]
    pub max_bfs_depth: usize,
}

fn default_perfection_timelines() -> u64 {
    50
}

fn default_monte_carlo_runs() -> usize {
    100
}

fn default_monte_carlo_horizon() -> f64 {
    30.0
}

fn default_max_bfs_states() -> usize {
    1024
}

fn default_max_bfs_depth() -> usize {
    16
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            base_topology_hash: None,
            created_at_sec: 0,
            require_byzantine_liveness: false,
            strict_full_perfection: false,
            perfection_timelines: default_perfection_timelines(),
            monte_carlo_runs: default_monte_carlo_runs(),
            monte_carlo_horizon_sec: default_monte_carlo_horizon(),
            max_bfs_states: default_max_bfs_states(),
            max_bfs_depth: default_max_bfs_depth(),
        }
    }
}

/// Static validation report produced by `DesignerCompiler::check_source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub valid: bool,
    pub enterprise_name: String,
    pub places_count: usize,
    pub transitions_count: usize,
    pub controllers_count: usize,
    pub diagnostics: Vec<String>,
}

/// Monte Carlo simulation summary produced by `DesignerCompiler::simulate_source`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimulationReport {
    pub enterprise_name: String,
    pub runs: usize,
    pub horizon_sec: f64,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub total_completed_transitions: u64,
    pub places_count: usize,
    pub transitions_count: usize,
}

/// Stateless EDL compiler, prover, simulator, and artifact bundler.
///
/// Sits strictly outside `edl-runtime` and produces signed/hashed [`VerifiedEnterpriseBundle`]
/// artifacts that the runtime verifies and hot-swaps without ever invoking parser/checker code.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesignerCompiler;

impl DesignerCompiler {
    /// Parses, type-checks (5 passes), and links an `.edl` design into AST + Petri Net.
    pub fn parse_and_link(
        edl_source: &str,
    ) -> Result<(EnterpriseAst, CyberneticPetriNet), DesignError> {
        let ast = parse_edl(edl_source).map_err(|e| DesignError::Parse(e.to_string()))?;
        if let Err(errors) = check_ast(&ast) {
            let diagnostics = errors.into_iter().map(|e| e.to_string()).collect();
            return Err(DesignError::StaticVerification(diagnostics));
        }
        let net = CyberneticPetriNet::link(&ast)
            .map_err(|e| DesignError::Linker(e.to_string()))?;
        Ok((ast, net))
    }

    /// Runs parse + 5-pass check + linker, returning structured diagnostics without aborting on lint failures.
    pub fn check_source(edl_source: &str) -> Result<CheckReport, DesignError> {
        match Self::parse_and_link(edl_source) {
            Ok((ast, net)) => Ok(CheckReport {
                valid: true,
                enterprise_name: ast.name,
                places_count: net.places.len(),
                transitions_count: net.transitions.len(),
                controllers_count: net.controllers.len(),
                diagnostics: Vec::new(),
            }),
            Err(DesignError::Parse(e)) => Ok(CheckReport {
                valid: false,
                enterprise_name: String::new(),
                places_count: 0,
                transitions_count: 0,
                controllers_count: 0,
                diagnostics: vec![format!("Parse error: {}", e)],
            }),
            Err(DesignError::StaticVerification(diags)) => Ok(CheckReport {
                valid: false,
                enterprise_name: String::new(),
                places_count: 0,
                transitions_count: 0,
                controllers_count: 0,
                diagnostics: diags,
            }),
            Err(DesignError::Linker(e)) => Ok(CheckReport {
                valid: false,
                enterprise_name: String::new(),
                places_count: 0,
                transitions_count: 0,
                controllers_count: 0,
                diagnostics: vec![format!("Linker error: {}", e)],
            }),
            Err(other) => Err(other),
        }
    }

    /// Executes cybernetic Monte Carlo timelines on a compiled design without touching live runtime state.
    pub fn simulate_source(
        edl_source: &str,
        runs: usize,
        horizon_sec: f64,
    ) -> Result<SimulationReport, DesignError> {
        let (_ast, net) = Self::parse_and_link(edl_source)?;
        let res = run_cybernetic_monte_carlo(&net, runs, horizon_sec);
        Ok(SimulationReport {
            enterprise_name: net.name.clone(),
            runs,
            horizon_sec,
            survival_rate_pct: res.survival_rate_pct,
            mean_ending_treasury: res.mean_ending_treasury,
            total_completed_transitions: res.total_completed_transitions,
            places_count: net.places.len(),
            transitions_count: net.transitions.len(),
        })
    }

    /// Derives the constitutional solvency floor (`i64`) from ledger places in the linked net.
    pub fn extract_solvency_floor(net: &CyberneticPetriNet) -> i64 {
        let total_floor: i128 = net
            .places
            .iter()
            .filter_map(|p| match p.kind {
                PlaceKind::LinearLedger { floor, .. } => Some(floor.max(0)),
                PlaceKind::EntityQueue { .. } => None,
            })
            .sum();
        total_floor.clamp(0, i64::MAX as i128) as i64
    }

    /// Proves algebraic P-invariants, BFS state-space invariants, Phase 1 Byzantine liveness,
    /// optional structural design checklist (perfection gauntlet), and seals a [`VerifiedEnterpriseBundle`].
    pub fn compile_bundle(
        edl_source: &str,
        opts: &CompileOptions,
    ) -> Result<VerifiedEnterpriseBundle, DesignError> {
        let (ast, net) = Self::parse_and_link(edl_source)?;
        Self::compile_bundle_from_linked(edl_source, &ast, net, opts)
    }

    /// Compiles and cryptographically signs a [`VerifiedEnterpriseBundle`] using an Ed25519 signing key.
    pub fn compile_signed_bundle(
        edl_source: &str,
        opts: &CompileOptions,
        signer_key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<VerifiedEnterpriseBundle, DesignError> {
        let mut bundle = Self::compile_bundle(edl_source, opts)?;
        bundle.sign_with_key(signer_key_id, signing_key)?;
        Ok(bundle)
    }

    /// Compiles already parsed/linked structures alongside raw `edl_source` into a sealed bundle.
    pub fn compile_bundle_from_linked(
        edl_source: &str,
        ast: &EnterpriseAst,
        net: CyberneticPetriNet,
        opts: &CompileOptions,
    ) -> Result<VerifiedEnterpriseBundle, DesignError> {
        let flat_net = net.to_flat_petri_net();

        let alg_cert = StateSpaceModelChecker::verify_algebraic_invariants(&flat_net)
            .map_err(|e| DesignError::ProofFailure(e.to_string()))?;
        let state_cert = StateSpaceModelChecker::verify_state_space(
            &flat_net,
            opts.max_bfs_states.max(1),
            opts.max_bfs_depth.max(1),
        )
        .map_err(|e| DesignError::ProofFailure(e.to_string()))?;

        // Heuristic judges (edl-judges) run only when the caller asks; model checking above is
        // the compile gate.
        let phase1 = PerfectionGauntlet::evaluate_phase1_byzantine_liveness(ast, &flat_net);
        if (opts.require_byzantine_liveness || opts.strict_full_perfection) && !phase1.byzantine_deadlock_free
        {
            return Err(DesignError::ProofFailure(format!(
                "Phase 1 Byzantine liveness failed ({} unhandled failure branches)",
                phase1.unhandled_failure_branches
            )));
        }

        let (perfection_nines, perfection_passed) =
            if opts.strict_full_perfection {
                let rep = PerfectionGauntlet::evaluate(ast, &flat_net, opts.perfection_timelines.max(1));
                if !rep.passes_perfection_test {
                    return Err(DesignError::PerfectionRejected {
                        achieved_nines: format!("{:.2}", rep.achieved_nines),
                        reason: format!(
                            "collusion_immune={}, axiomatic_ok={}, lyapunov_stable={}",
                            rep.phase2.collusion_immune,
                            rep.phase3.axiomatic_independence_passed,
                            rep.phase4.lyapunov_stable
                        ),
                    });
                }
                (Some(rep.achieved_nines), true)
            } else {
                (None, false)
            };

        let canary_survival_rate_pct = if opts.monte_carlo_runs > 0 {
            let sim_res = run_cybernetic_monte_carlo(
                &net,
                opts.monte_carlo_runs,
                opts.monte_carlo_horizon_sec,
            );
            Some(sim_res.survival_rate_pct)
        } else {
            None
        };

        let capabilities: Vec<ActorCapabilitySpec> = ast
            .all_actors()
            .iter()
            .map(ActorCapabilitySpec::from_actor)
            .collect();
        let solvency_floor = Self::extract_solvency_floor(&net);
        let source_hash = sha256_hex(edl_source.as_bytes());

        let proof = ProofAttestation {
            algebraic_hash: alg_cert.algebraic_hash,
            conservation_proven: alg_cert.conservation_proven,
            structurally_bounded: alg_cert.structurally_bounded,
            state_space_hash: state_cert.state_space_hash,
            verified_states: state_cert.verified_states,
            verified_transitions: state_cert.verified_transitions,
            phase1_byzantine_deadlock_free: phase1.byzantine_deadlock_free,
            perfection_nines,
            perfection_passed,
            canary_survival_rate_pct,
        };

        VerifiedEnterpriseBundle::seal(BundleSealInput {
            enterprise_name: ast.name.clone(),
            net,
            capabilities,
            solvency_floor,
            proof,
            source_hash,
            base_topology_hash: opts.base_topology_hash.clone(),
            created_at_sec: opts.created_at_sec,
        })
        .map_err(DesignError::from)
    }

    fn evaluate_and_compile_proposal(
        current_edl: &str,
        proposal: &WorkflowProposalRequest,
        opts: &CompileOptions,
    ) -> Result<(String, WorkflowCanaryReport, VerifiedEnterpriseBundle), DesignError> {
        let (merged_edl, canary, net) =
            WorkflowEvolutionEngine::evaluate_and_canary_test(current_edl, proposal)
                .map_err(DesignError::Evolution)?;
        let merged_ast =
            parse_edl(&merged_edl).map_err(|e| DesignError::Parse(e.to_string()))?;
        let bundle = Self::compile_bundle_from_linked(&merged_edl, &merged_ast, net, opts)?;
        Ok((merged_edl, canary, bundle))
    }

    /// Synthesizes an actor evolution proposal, canary-tests it, and compiles a verified bundle.
    pub fn propose_evolution(
        current_edl: &str,
        req: &WorkflowSynthesizeRequest,
        opts: &CompileOptions,
    ) -> Result<(WorkflowProposalRequest, String, WorkflowCanaryReport, VerifiedEnterpriseBundle), DesignError>
    {
        let current_ast =
            parse_edl(current_edl).map_err(|e| DesignError::Parse(e.to_string()))?;
        let proposal = WorkflowEvolutionEngine::synthesize_from_intent(req, &current_ast)
            .map_err(DesignError::Evolution)?;
        let (merged_edl, canary, bundle) =
            Self::evaluate_and_compile_proposal(current_edl, &proposal, opts)?;
        Ok((proposal, merged_edl, canary, bundle))
    }

    /// Compiles an organism morphogenesis directive into a verified bundle ready for runtime deployment.
    pub fn apply_organism_directive(
        current_edl: &str,
        req: &OrganismCapabilityRequest,
        opts: &CompileOptions,
    ) -> Result<(MorphogenesisPlan, String, WorkflowCanaryReport, VerifiedEnterpriseBundle), DesignError>
    {
        let current_ast =
            parse_edl(current_edl).map_err(|e| DesignError::Parse(e.to_string()))?;
        let plan = WorkflowEvolutionEngine::compile_organism_request(req, &current_ast)
            .map_err(DesignError::Evolution)?;
        let (merged_edl, canary, bundle) =
            Self::evaluate_and_compile_proposal(current_edl, &plan.proposal, opts)?;
        Ok((plan, merged_edl, canary, bundle))
    }

    /// Synthesizes a self-healing quarantine workflow patch from an observed anomaly and compiles a bundle.
    pub fn synthesize_healing_bundle(
        current_edl: &str,
        diag: &AnomalyDiagnosticInput,
        generator: &dyn PatchSynthesisBackend,
        opts: &CompileOptions,
    ) -> Result<(WorkflowProposalRequest, String, WorkflowCanaryReport, VerifiedEnterpriseBundle), DesignError>
    {
        let (proposal, merged_edl, canary, net) =
            WorkflowEvolutionEngine::synthesize_verified_healing_patch(
                current_edl,
                diag,
                generator,
            )
            .map_err(DesignError::Evolution)?;
        let merged_ast =
            parse_edl(&merged_edl).map_err(|e| DesignError::Parse(e.to_string()))?;
        let bundle = Self::compile_bundle_from_linked(&merged_edl, &merged_ast, net, opts)?;
        Ok((proposal, merged_edl, canary, bundle))
    }
}
