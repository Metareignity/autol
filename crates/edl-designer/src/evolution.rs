use edl_ast::*;
use edl_kernel::run_cybernetic_monte_carlo;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkflowTier {
    #[serde(rename = "Tier 1: Local Craft")]
    Tier1LocalCraft,
    #[serde(rename = "Tier 2: Inter-Departmental")]
    Tier2InterDepartmental,
    #[serde(rename = "Tier 3: Constitutional")]
    Tier3Constitutional,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowProposalRequest {
    pub proposer: String,
    pub title: String,
    pub rationale: String,
    pub tier: WorkflowTier,
    pub entity: Option<String>,
    pub new_states: Vec<String>,
    /// Which of `new_states` are end states (work rests there).
    #[serde(default)]
    pub new_ends: Vec<String>,
    pub edl_fragment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MorphogenesisApprovalPolicy {
    AutonomousAfterFormalProof,
    DualControlPeerAndSecurity,
    FounderSignatureRequired { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OrganismCapabilityRequest {
    HireHuman {
        role_name: String,
        title: String,
        department: String,
        reports_to: String,
        daily_wage_usd: u64,
        source_ledger: String,
        budget_ledger: String,
        budget_transfer_usd: i64,
        target_entity: String,
        from_state: String,
        to_state: String,
        err_state: String,
        task_name: String,
        #[serde(default)]
        allow_tools: Vec<String>,
        #[serde(default)]
        deny_tools: Vec<String>,
        #[serde(default)]
        require_founder_ratification: bool,
        rationale: String,
    },
    SpawnWorkerPod {
        actor_name: String,
        driver: String,
        level: String,
        department: String,
        reports_to: String,
        headcount: u64,
        shifts: u8,
        daily_wage_usd: u64,
        spend_ledger: String,
        spend_cap_usd: i64,
        #[serde(default)]
        allow_tools: Vec<String>,
        #[serde(default)]
        deny_tools: Vec<String>,
        target_entity: String,
        from_state: String,
        to_state: String,
        err_state: String,
        task_name: String,
        spend_amount: i64,
        rationale: String,
    },
    CharterSubDepartment {
        dept_name: String,
        lead_actor: String,
        lead_driver: String,
        #[serde(default)]
        lead_kind_human: bool,
        entity_name: String,
        source_ledger: String,
        budget_ledger: String,
        budget_transfer_usd: i64,
        initial_state: String,
        active_state: String,
        terminal_ok_state: String,
        terminal_err_state: String,
        primary_task: String,
        secondary_task: String,
        secondary_spend: i64,
        #[serde(default)]
        require_founder_ratification: bool,
        rationale: String,
    },
    AddWorkflowRoute {
        proposer: String,
        title: String,
        tier: WorkflowTier,
        entity: String,
        #[serde(default)]
        new_states: Vec<String>,
        from_state: String,
        to_state: String,
        err_state: String,
        actor_name: String,
        task_name: String,
        spend_ledger: String,
        spend_amount: i64,
        #[serde(default)]
        inhibit_places: Vec<String>,
        #[serde(default)]
        constitution_guard: Option<String>,
        rationale: String,
    },
    OnboardExternalTool {
        tool_name: String,
        endpoint_url: String,
        department: String,
        owner_actor: String,
        spend_ledger: String,
        cost_usd: i64,
        rationale: String,
    },
    RequestAutoLCodeChange {
        source_dept: String,
        reporter_actor: String,
        target_crate: String,
        summary: String,
    },
    Intent(WorkflowSynthesizeRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MorphogenesisPlan {
    pub proposal: WorkflowProposalRequest,
    pub approval_policy: MorphogenesisApprovalPolicy,
    pub kernel_injections: Vec<(String, u64)>,
    pub registered_department: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowSynthesizeRequest {
    pub actor_id: String,
    /// Why the change is proposed (recorded as the rationale; never parsed for structure).
    pub intent: String,
    pub department: Option<String>,
    /// The proposed declarations (the body of an enterprise). Required: intent text never
    /// decides structure.
    #[serde(default)]
    pub edl_fragment: Option<String>,
    /// Entity whose state machine gains `new_states`.
    #[serde(default)]
    pub entity: Option<String>,
    #[serde(default)]
    pub new_states: Vec<String>,
    /// Which of `new_states` are end states.
    #[serde(default)]
    pub new_ends: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowCanaryReport {
    pub passed: bool,
    pub timelines_run: usize,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub completed_transitions: usize,
    pub formal_verification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowProposalRecord {
    pub id: String,
    pub proposer: String,
    pub title: String,
    pub rationale: String,
    pub tier: WorkflowTier,
    pub status: String,
    pub edl_fragment: String,
    pub canary_report: Option<WorkflowCanaryReport>,
    pub timestamp_sec: u64,
    pub new_state_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyDiagnosticInput {
    pub fingerprint: String,
    pub category: String,
    pub source: String,
    pub error_detail: String,
    pub entity: Option<String>,
}

pub trait PatchSynthesisBackend: Send + Sync + std::fmt::Debug {
    fn synthesize_patch(
        &self,
        diagnosis: &AnomalyDiagnosticInput,
        current_ast: &EnterpriseAst,
    ) -> Result<WorkflowProposalRequest, String>;
}

/// Deterministic diagnostic patch synthesizer producing valid quarantine / remediation
/// EDL workflow fragments tailored to any unknown failure category/source.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiagnosticEdlGenerator;

impl PatchSynthesisBackend for DiagnosticEdlGenerator {
    fn synthesize_patch(
        &self,
        diagnosis: &AnomalyDiagnosticInput,
        current_ast: &EnterpriseAst,
    ) -> Result<WorkflowProposalRequest, String> {
        let safe_source: String = diagnosis
            .source
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(24)
            .collect();
        let src_tag = if safe_source.is_empty() {
            "ANOMALY"
        } else {
            &safe_source
        };
        let state_name = format!("QUARANTINE_{}", src_tag.to_ascii_uppercase());

        // Prefer UnknownFailureTriage when declared in the Enterprise AST so existing actors & ledgers connect cleanly
        let has_unknown_triage = current_ast
            .fsms
            .iter()
            .any(|f| f.entity == "UnknownFailureTriage");
        let has_sre = current_ast.actors.iter().any(|a| a.name == "sre_commander");
        let has_reserve = current_ast
            .ledgers
            .iter()
            .any(|l| l.name.trim_start_matches('$') == "EmergencyIncidentReserve");

        if has_unknown_triage && has_sre && has_reserve {
            let fragment = format!(
                "    // Dynamic Self-Healing Quarantine Route for {source} ({fp})\n    #UnknownFailureTriage<REMEDIATION_SYNTHESIZED> -> #UnknownFailureTriage<{state}>\n    #UnknownFailureTriage<{state}> -> *sre_commander\n        task: \"quarantine_synthesized_anomaly\" {{ difficulty: D3_Component, accuracy: Strict, risk: medium, domain: SiteReliability, category: IncidentMitigation, sla_seconds: 300 }}\n        spend: $EmergencyIncidentReserve => 25\n        ok: -> #UnknownFailureTriage<VERIFIED_RESOLVED>\n        err: ?escalate -> #UnknownFailureTriage<HUMAN_ESCALATED>",
                source = diagnosis.source,
                fp = &diagnosis.fingerprint[..diagnosis.fingerprint.len().min(12)],
                state = state_name,
            );
            return Ok(WorkflowProposalRequest {
                proposer: "sre_commander".to_string(),
                title: format!("Dynamic Anomaly Quarantine ({})", src_tag),
                rationale: format!("{}: {}", diagnosis.category, diagnosis.error_detail),
                tier: WorkflowTier::Tier1LocalCraft,
                entity: Some("UnknownFailureTriage".to_string()),
                new_states: vec![state_name],
                new_ends: Vec::new(),
                edl_fragment: fragment,
            });
        }

        Ok(WorkflowProposalRequest {
            proposer: "autonomous_supervisor".to_string(),
            title: format!("Diagnostic Telemetry Mitigation ({})", src_tag),
            rationale: format!("{}: {}", diagnosis.category, diagnosis.error_detail),
            tier: WorkflowTier::Tier1LocalCraft,
            entity: None,
            new_states: Vec::new(),
            new_ends: Vec::new(),
            edl_fragment: format!(
                "    // Self-Healing Note for {} ({}): {}",
                diagnosis.source, diagnosis.category, diagnosis.error_detail
            ),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WorkflowEvolutionEngine;

impl WorkflowEvolutionEngine {
    fn validate_edl_ident(raw: &str, label: &str) -> Result<String, String> {
        let trimmed = raw.trim().trim_start_matches(['*', '$', '#']);
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || !trimmed
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return Err(format!(
                "INVALID_EDL_IDENTIFIER: '{}' is not a valid safe identifier for {}",
                raw, label
            ));
        }
        Ok(trimmed.to_string())
    }

    fn sanitize_comment_or_str(raw: &str) -> String {
        raw.chars()
            .filter(|c| !matches!(c, '"' | '\\' | '\r' | '\n' | '\0'))
            .take(180)
            .collect()
    }

    fn normalize_quiescent_state(raw: &str, is_ok: bool) -> Result<String, String> {
        let base = Self::validate_edl_ident(raw, "terminal_state")?.to_ascii_uppercase();
        let has_quiescent_kw = [
            "RESOLVED",
            "COMMITTED",
            "ONBOARDED",
            "PAID",
            "MERGED",
            "REJECTED",
            "PROMOTED",
            "QUARANTINED",
            "DISMISSED",
            "CLOSED",
        ]
        .iter()
        .any(|kw| base.contains(kw));
        if has_quiescent_kw {
            Ok(base)
        } else if is_ok {
            Ok(format!("{}_RESOLVED", base))
        } else {
            Ok(format!("{}_QUARANTINED", base))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_actor_block(
        actor_name: &str,
        is_human: bool,
        headcount: u64,
        shifts: u8,
        wage_daily: u64,
        level: &str,
        department: &str,
        reports_to: &str,
        driver: &str,
        spend_ledger: &str,
        spend_cap: i64,
        allow_tools: &[String],
        deny_tools: &[String],
        contract_summary: &str,
    ) -> String {
        let kind_kw = if is_human { "*human" } else { "*ai" };
        let allow_list = if allow_tools.is_empty() {
            vec!["workflow:execute".to_string(), "worm:append".to_string()]
        } else {
            allow_tools
                .iter()
                .map(|s| Self::sanitize_comment_or_str(s))
                .collect()
        };
        let mut deny_list: Vec<String> = deny_tools
            .iter()
            .map(|s| Self::sanitize_comment_or_str(s))
            .collect();
        for required_block in ["treasury:direct_withdraw", "coolify:prod_deploy"] {
            if !deny_list.iter().any(|d| d == required_block) {
                deny_list.push(required_block.to_string());
            }
        }
        let format_strs = |items: &[String]| -> String {
            items
                .iter()
                .map(|s| format!("\"{}\"", s))
                .collect::<Vec<_>>()
                .join(", ")
        };

        format!(
            r#"    {kind_kw} {actor_name} {{
        headcount: {headcount}
        shifts: {shifts}
        wage_daily: {wage_daily}
        level: "{level}"
        team: "{department}"
        reports_to: *{reports_to}
        scope: ["{department_slug}/*"]
        contract: "{contract}"
        skills: ["workflow_execution", "{department_slug}"]
        workspace: "target/workspaces/{actor_name}"
        persistence: durable
        allow_tools: [{allow}]
        deny_tools: [{deny}]
        spend_cap: ${spend_ledger} => {spend_cap}
        driver: "{driver}"
        ~dist {{
            latency: LogNormal(1.1, 0.2),
            pass: Beta(9.6, 0.4),
            cost: Gamma(3.0, 0.6)
        }}
    }}"#,
            kind_kw = kind_kw,
            actor_name = actor_name,
            headcount = headcount.max(1),
            shifts = shifts.max(1),
            wage_daily = wage_daily.max(10),
            level = Self::sanitize_comment_or_str(level),
            department = Self::sanitize_comment_or_str(department),
            department_slug = department
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>(),
            reports_to = reports_to,
            contract = Self::sanitize_comment_or_str(contract_summary),
            allow = format_strs(&allow_list),
            deny = format_strs(&deny_list),
            spend_ledger = spend_ledger,
            spend_cap = spend_cap.max(100),
            driver = Self::sanitize_comment_or_str(driver),
        )
    }

    fn resolve_existing_ledger(ast: &EnterpriseAst, preferred: &str) -> Result<String, String> {
        let pref = Self::validate_edl_ident(preferred, "ledger")?;
        if ast.ledgers.iter().any(|l| l.name == pref) {
            return Ok(pref);
        }
        ast.ledgers
            .first()
            .map(|l| l.name.clone())
            .ok_or_else(|| format!("Enterprise '{}' defines no ledgers", ast.name))
    }

    fn resolve_existing_actor(ast: &EnterpriseAst, preferred: &str) -> Result<String, String> {
        let pref = Self::validate_edl_ident(preferred, "actor")?;
        let actors = ast.all_actors();
        if actors.iter().any(|a| a.name == pref) {
            return Ok(pref);
        }
        // Kind-blind: the first declared seat.
        actors
            .first()
            .map(|a| a.name.clone())
            .ok_or_else(|| format!("Enterprise '{}' defines no seats", ast.name))
    }

    /// Compiles any structured or natural-language Living Organism request into a
    /// verified-ready EDL proposal + tiered approval gate + initial kernel injections.
    pub fn compile_organism_request(
        req: &OrganismCapabilityRequest,
        current_ast: &EnterpriseAst,
    ) -> Result<MorphogenesisPlan, crate::DesignError> {
        Self::compile_organism_request_inner(req, current_ast)
            .map_err(crate::DesignError::Evolution)
    }

    fn compile_organism_request_inner(
        req: &OrganismCapabilityRequest,
        current_ast: &EnterpriseAst,
    ) -> Result<MorphogenesisPlan, String> {
        match req {
            OrganismCapabilityRequest::HireHuman {
                role_name,
                title,
                department,
                reports_to,
                daily_wage_usd,
                source_ledger,
                budget_ledger,
                budget_transfer_usd,
                target_entity,
                from_state,
                to_state,
                err_state,
                task_name,
                allow_tools,
                deny_tools,
                require_founder_ratification,
                rationale,
            } => {
                let role_id = Self::validate_edl_ident(role_name, "role_name")?;
                let dept_clean = Self::sanitize_comment_or_str(department);
                let reports_id = Self::resolve_existing_actor(current_ast, reports_to)?;
                let src_ledger = Self::resolve_existing_ledger(current_ast, source_ledger)?;
                let target_budget = Self::validate_edl_ident(budget_ledger, "budget_ledger")?;
                let ent_id = Self::validate_edl_ident(target_entity, "target_entity")?;
                let from_st = Self::validate_edl_ident(from_state, "from_state")?;
                let to_st = Self::validate_edl_ident(to_state, "to_state")?;
                let err_st = Self::validate_edl_ident(err_state, "err_state")?;
                let task_id = Self::validate_edl_ident(task_name, "task_name")?;

                if *budget_transfer_usd <= 0 {
                    return Err("budget_transfer_usd must be positive".to_string());
                }

                let mut decls = Vec::new();
                let mut spend_ledger_name = target_budget.clone();
                if !current_ast.ledgers.iter().any(|l| l.name == target_budget) {
                    // 0-init preserves total capital invariant across hot_swap_topology
                    decls.push(format!(
                        "    $ledger {}<USD> {{ init: 0, floor: 0 }}",
                        target_budget
                    ));
                }

                let mut new_states = Vec::new();
                let mut new_ends = Vec::new();
                if !current_ast.fsms.iter().any(|f| f.entity == ent_id) {
                    let ok_term = Self::normalize_quiescent_state(&to_st, true)?;
                    let err_term = Self::normalize_quiescent_state(&err_st, false)?;
                    decls.push(format!(
                        "    #entity {e} {{ id: string, owner: string }}\n    ~fsm #{e}: [{f} -> {t} -> {er}] end: [{t}, {er}]",
                        e = ent_id,
                        f = from_st,
                        t = ok_term,
                        er = err_term
                    ));
                } else {
                    if let Some(fsm) = current_ast.fsms.iter().find(|f| f.entity == ent_id) {
                        for st in [&from_st, &to_st, &err_st] {
                            if !fsm.states.contains(st) && !new_states.contains(st) {
                                new_states.push(st.clone());
                                if st != &from_st {
                                    new_ends.push(st.clone());
                                }
                            }
                        }
                    }
                    spend_ledger_name = if current_ast.ledgers.iter().any(|l| l.name == target_budget)
                    {
                        target_budget.clone()
                    } else {
                        src_ledger.clone()
                    };
                }

                if !current_ast.all_actors().iter().any(|a| a.name == role_id) {
                    decls.push(Self::render_actor_block(
                        &role_id,
                        true,
                        1,
                        1,
                        *daily_wage_usd,
                        title,
                        &dept_clean,
                        &reports_id,
                        "human_steward",
                        &src_ledger,
                        (*budget_transfer_usd).max(1000),
                        allow_tools,
                        deny_tools,
                        rationale,
                    ));
                }

                let coordinator = Self::resolve_existing_actor(current_ast, "recruiting_director")?;
                let fund_state = format!("FUNDED_{}", role_id.to_ascii_uppercase());
                if current_ast.fsms.iter().any(|f| f.entity == ent_id)
                    && !new_states.contains(&fund_state)
                {
                    new_states.insert(0, fund_state.clone());
                }

                let ok_dest = if !current_ast.fsms.iter().any(|f| f.entity == ent_id) {
                    Self::normalize_quiescent_state(&to_st, true)?
                } else {
                    to_st.clone()
                };
                let err_dest = if !current_ast.fsms.iter().any(|f| f.entity == ent_id) {
                    Self::normalize_quiescent_state(&err_st, false)?
                } else {
                    err_st.clone()
                };

                let route_edl = if decls.iter().any(|d| d.contains(&format!("$ledger {}<", target_budget)))
                    && current_ast.fsms.iter().any(|f| f.entity == ent_id)
                {
                    format!(
                        r#"    #{ent}<{from_st}> -> *{coord}
        task: "fund_hired_human_role_{role}" {{ difficulty: D3_Component, accuracy: Critical, risk: medium, domain: GovernanceAndLegal, category: CapitalAllocation, sla_seconds: 900 }}
        settle_net: ${src} => ${dst} ({amt})
        ok: -> #{ent}<{fund_st}>
        err: ?escalate -> #{ent}<{err_dest}>

    #{ent}<{fund_st}> -> *{role}
        task: "{task_id}" {{ difficulty: D3_Component, accuracy: Strict, risk: medium, domain: GovernanceAndLegal, category: DualControlRatification, sla_seconds: 3600 }}
        spend: ${dst} => {wage}
        ok: -> #{ent}<{ok_dest}>
        err: ?escalate -> #{ent}<{err_dest}>"#,
                        ent = ent_id,
                        from_st = from_st,
                        coord = coordinator,
                        role = role_id,
                        src = src_ledger,
                        dst = spend_ledger_name,
                        amt = budget_transfer_usd,
                        fund_st = fund_state,
                        err_dest = err_dest,
                        task_id = task_id,
                        wage = (*daily_wage_usd as i64).min(*budget_transfer_usd).max(1),
                        ok_dest = ok_dest,
                    )
                } else {
                    let effective_spend = (*daily_wage_usd as i128).clamp(10, 500);
                    let use_ledger = if decls.iter().any(|d| d.contains(&format!("$ledger {}<", target_budget))) {
                        src_ledger.clone()
                    } else {
                        spend_ledger_name.clone()
                    };
                    format!(
                        r#"    #{ent}<{from_st}> -> *{role}
        task: "{task_id}" {{ difficulty: D3_Component, accuracy: Strict, risk: medium, domain: GovernanceAndLegal, category: DualControlRatification, sla_seconds: 3600 }}
        spend: ${ledger} => {spend}
        ok: -> #{ent}<{ok_dest}>
        err: ?escalate -> #{ent}<{err_dest}>"#,
                        ent = ent_id,
                        from_st = from_st,
                        role = role_id,
                        task_id = task_id,
                        ledger = use_ledger,
                        spend = effective_spend,
                        ok_dest = ok_dest,
                        err_dest = err_dest,
                    )
                };

                decls.push(route_edl);
                let mut injections = vec![(format!("#{}<{}>", ent_id, from_st), 1)];
                if current_ast.fsms.iter().any(|f| f.entity == "WorkforceRequisition") {
                    injections.push(("#WorkforceRequisition<SENSED>".to_string(), 1));
                }

                let policy = if *require_founder_ratification {
                    MorphogenesisApprovalPolicy::FounderSignatureRequired {
                        reason: format!(
                            "Tier 3 Human Stewardship Hiring ({}) mandates Founder Ed25519 signature",
                            role_id
                        ),
                    }
                } else {
                    MorphogenesisApprovalPolicy::DualControlPeerAndSecurity
                };

                Ok(MorphogenesisPlan {
                    proposal: WorkflowProposalRequest {
                        proposer: coordinator,
                        title: format!("Hire Human Role: {} ({})", Self::sanitize_comment_or_str(title), role_id),
                        rationale: Self::sanitize_comment_or_str(rationale),
                        tier: if *require_founder_ratification {
                            WorkflowTier::Tier3Constitutional
                        } else {
                            WorkflowTier::Tier2InterDepartmental
                        },
                        entity: Some(ent_id),
                        new_states,
                        new_ends: new_ends.clone(),
                        edl_fragment: decls.join("\n\n"),
                    },
                    approval_policy: policy,
                    kernel_injections: injections,
                    registered_department: dept_clean,
                })
            }

            OrganismCapabilityRequest::SpawnWorkerPod {
                actor_name,
                driver,
                level,
                department,
                reports_to,
                headcount,
                shifts,
                daily_wage_usd,
                spend_ledger,
                spend_cap_usd,
                allow_tools,
                deny_tools,
                target_entity,
                from_state,
                to_state,
                err_state,
                task_name,
                spend_amount,
                rationale,
            } => {
                let actor_id = Self::validate_edl_ident(actor_name, "actor_name")?;
                let reports_id = Self::resolve_existing_actor(current_ast, reports_to)?;
                let ledger_id = Self::resolve_existing_ledger(current_ast, spend_ledger)?;
                let ent_id = Self::validate_edl_ident(target_entity, "target_entity")?;
                let from_st = Self::validate_edl_ident(from_state, "from_state")?;
                let to_st = Self::validate_edl_ident(to_state, "to_state")?;
                let err_st = Self::validate_edl_ident(err_state, "err_state")?;
                let task_id = Self::validate_edl_ident(task_name, "task_name")?;
                let dept_clean = Self::sanitize_comment_or_str(department);

                let mut decls = Vec::new();
                let mut new_states = Vec::new();
                let mut new_ends = Vec::new();
                let (ok_dest, err_dest) = if let Some(fsm) = current_ast.fsms.iter().find(|f| f.entity == ent_id) {
                    for st in [&from_st, &to_st, &err_st] {
                        if !fsm.states.contains(st) && !new_states.contains(st) {
                            new_states.push(st.clone());
                            if st != &from_st {
                                new_ends.push(st.clone());
                            }
                        }
                    }
                    (to_st.clone(), err_st.clone())
                } else {
                    let ok_q = Self::normalize_quiescent_state(&to_st, true)?;
                    let err_q = Self::normalize_quiescent_state(&err_st, false)?;
                    decls.push(format!(
                        "    #entity {e} {{ id: string }}\n    ~fsm #{e}: [{f} -> {t} -> {er}] end: [{t}, {er}]",
                        e = ent_id,
                        f = from_st,
                        t = ok_q,
                        er = err_q
                    ));
                    (ok_q, err_q)
                };

                if !current_ast.all_actors().iter().any(|a| a.name == actor_id) {
                    decls.push(Self::render_actor_block(
                        &actor_id,
                        false,
                        *headcount,
                        *shifts,
                        *daily_wage_usd,
                        level,
                        &dept_clean,
                        &reports_id,
                        driver,
                        &ledger_id,
                        *spend_cap_usd,
                        allow_tools,
                        deny_tools,
                        rationale,
                    ));
                }

                let spend_clause = if *spend_amount > 0 {
                    format!("\n        spend: ${} => {}", ledger_id, spend_amount)
                } else {
                    String::new()
                };
                decls.push(format!(
                    r#"    #{ent}<{from_st}> -> *{actor}
        task: "{task}" {{ difficulty: D3_Component, accuracy: Strict, risk: medium, domain: SoftwareEngineering, category: ArchitectureDesign, sla_seconds: 1800 }}{spend_clause}
        ok: -> #{ent}<{ok_dest}>
        err: ?escalate -> #{ent}<{err_dest}>"#,
                    ent = ent_id,
                    from_st = from_st,
                    actor = actor_id,
                    task = task_id,
                    spend_clause = spend_clause,
                    ok_dest = ok_dest,
                    err_dest = err_dest,
                ));

                Ok(MorphogenesisPlan {
                    proposal: WorkflowProposalRequest {
                        proposer: reports_id,
                        title: format!("Spawn Specialist Pod: {}", actor_id),
                        rationale: Self::sanitize_comment_or_str(rationale),
                        tier: WorkflowTier::Tier2InterDepartmental,
                        entity: Some(ent_id.clone()),
                        new_states,
                        new_ends: new_ends.clone(),
                        edl_fragment: decls.join("\n\n"),
                    },
                    approval_policy: MorphogenesisApprovalPolicy::DualControlPeerAndSecurity,
                    kernel_injections: vec![(format!("#{}<{}>", ent_id, from_st), 1)],
                    registered_department: dept_clean,
                })
            }

            OrganismCapabilityRequest::CharterSubDepartment {
                dept_name,
                lead_actor,
                lead_driver,
                lead_kind_human,
                entity_name,
                source_ledger,
                budget_ledger,
                budget_transfer_usd,
                initial_state,
                active_state,
                terminal_ok_state,
                terminal_err_state,
                primary_task,
                secondary_task,
                secondary_spend,
                require_founder_ratification,
                rationale,
            } => {
                let dept_clean = Self::sanitize_comment_or_str(dept_name);
                let actor_id = Self::validate_edl_ident(lead_actor, "lead_actor")?;
                let ent_id = Self::validate_edl_ident(entity_name, "entity_name")?;
                let src_ledger = Self::resolve_existing_ledger(current_ast, source_ledger)?;
                let bud_ledger = Self::validate_edl_ident(budget_ledger, "budget_ledger")?;
                let init_st = Self::validate_edl_ident(initial_state, "initial_state")?;
                let act_st = Self::validate_edl_ident(active_state, "active_state")?;
                let ok_st = Self::normalize_quiescent_state(terminal_ok_state, true)?;
                let err_st = Self::normalize_quiescent_state(terminal_err_state, false)?;
                let task1 = Self::validate_edl_ident(primary_task, "primary_task")?;
                let task2 = Self::validate_edl_ident(secondary_task, "secondary_task")?;

                if current_ast.fsms.iter().any(|f| f.entity == ent_id) {
                    return Err(format!(
                        "Entity '{}' already exists in enterprise; use AddWorkflowRoute to extend it",
                        ent_id
                    ));
                }
                if *budget_transfer_usd <= 0 || *secondary_spend <= 0 || *secondary_spend > *budget_transfer_usd {
                    return Err(format!(
                        "Invalid conserved sub-department budget transfer={} / secondary_spend={}",
                        budget_transfer_usd, secondary_spend
                    ));
                }

                let mut decls = Vec::new();
                if !current_ast.ledgers.iter().any(|l| l.name == bud_ledger) {
                    // Zero init guarantees sum of linear capital invariants holds on hot_swap_topology
                    decls.push(format!(
                        "    $ledger {}<USD> {{ init: 0, floor: 0 }}",
                        bud_ledger
                    ));
                }
                decls.push(format!(
                    "    #entity {e} {{ id: string, dept: string }}\n    ~fsm #{e}: [{s0} -> {s1} -> {s2} -> {s3}] end: [{s2}, {s3}]",
                    e = ent_id,
                    s0 = init_st,
                    s1 = act_st,
                    s2 = ok_st,
                    s3 = err_st
                ));

                let reports_id = Self::resolve_existing_actor(current_ast, "enterprise_design_architect")?;
                if !current_ast.all_actors().iter().any(|a| a.name == actor_id) {
                    decls.push(Self::render_actor_block(
                        &actor_id,
                        *lead_kind_human,
                        1,
                        1,
                        280,
                        &format!("{}Lead", dept_clean.replace(' ', "")),
                        &dept_clean,
                        &reports_id,
                        lead_driver,
                        &src_ledger,
                        *budget_transfer_usd,
                        &["department:execute".to_string(), "workflow:deliver".to_string()],
                        &["treasury:direct_withdraw".to_string(), "coolify:prod_deploy".to_string()],
                        rationale,
                    ));
                }

                let allocator = Self::resolve_existing_actor(current_ast, "enterprise_design_architect")?;
                decls.push(format!(
                    r#"    #{ent}<{s0}> -> *{alloc}
        task: "{task1}" {{ difficulty: D3_Component, accuracy: Critical, risk: medium, domain: GovernanceAndLegal, category: CapitalAllocation, sla_seconds: 900 }}
        settle_net: ${src} => ${bud} ({amt})
        ok: -> #{ent}<{s1}>
        err: ?escalate -> #{ent}<{s3}>

    #{ent}<{s1}> -> *{lead}
        task: "{task2}" {{ difficulty: D3_Component, accuracy: Strict, risk: medium, domain: GovernanceAndLegal, category: ArchitectureDesign, sla_seconds: 1800 }}
        spend: ${bud} => {spend2}
        ok: -> #{ent}<{s2}>
        err: ?escalate -> #{ent}<{s3}>"#,
                    ent = ent_id,
                    s0 = init_st,
                    s1 = act_st,
                    s2 = ok_st,
                    s3 = err_st,
                    alloc = allocator,
                    lead = actor_id,
                    task1 = task1,
                    task2 = task2,
                    src = src_ledger,
                    bud = bud_ledger,
                    amt = budget_transfer_usd,
                    spend2 = secondary_spend,
                ));

                let policy = if *require_founder_ratification {
                    MorphogenesisApprovalPolicy::FounderSignatureRequired {
                        reason: format!(
                            "Tier 3 Sub-Department Charter '{}' requires Founder Ed25519 signature",
                            dept_clean
                        ),
                    }
                } else {
                    MorphogenesisApprovalPolicy::DualControlPeerAndSecurity
                };

                Ok(MorphogenesisPlan {
                    proposal: WorkflowProposalRequest {
                        proposer: allocator,
                        title: format!("Charter Sub-Department: {}", dept_clean),
                        rationale: Self::sanitize_comment_or_str(rationale),
                        tier: if *require_founder_ratification {
                            WorkflowTier::Tier3Constitutional
                        } else {
                            WorkflowTier::Tier2InterDepartmental
                        },
                        entity: None,
                        new_states: Vec::new(),
                        new_ends: Vec::new(),
                        edl_fragment: decls.join("\n\n"),
                    },
                    approval_policy: policy,
                    kernel_injections: vec![(format!("#{}<{}>", ent_id, init_st), 1)],
                    registered_department: dept_clean,
                })
            }

            OrganismCapabilityRequest::AddWorkflowRoute {
                proposer,
                title,
                tier,
                entity,
                new_states,
                from_state,
                to_state,
                err_state,
                actor_name,
                task_name,
                spend_ledger,
                spend_amount,
                inhibit_places,
                constitution_guard,
                rationale,
            } => {
                let ent_id = Self::validate_edl_ident(entity, "entity")?;
                let from_st = Self::validate_edl_ident(from_state, "from_state")?;
                let to_st = Self::validate_edl_ident(to_state, "to_state")?;
                let err_st = Self::validate_edl_ident(err_state, "err_state")?;
                let actor_id = Self::resolve_existing_actor(current_ast, actor_name)?;
                let prop_id = Self::validate_edl_ident(proposer, "proposer")?;
                let ledger_id = Self::resolve_existing_ledger(current_ast, spend_ledger)?;
                let task_id = Self::validate_edl_ident(task_name, "task_name")?;

                let mut clean_states = Vec::new();
                for s in new_states {
                    clean_states.push(Self::validate_edl_ident(s, "new_state")?);
                }

                let mut clauses = String::new();
                if let Some(ref cg) = constitution_guard {
                    let g_ident = Self::validate_edl_ident(cg, "constitution_guard")?;
                    clauses.push_str(&format!("\n        guard: !constitution.{}", g_ident));
                }
                for inh in inhibit_places {
                    if inh.starts_with('#') && inh.contains('<') && inh.ends_with('>') {
                        clauses.push_str(&format!("\n        inhibited_by: {}", inh));
                    }
                }
                if *spend_amount > 0 {
                    clauses.push_str(&format!("\n        spend: ${} => {}", ledger_id, spend_amount));
                }

                let frag = format!(
                    r#"    #{ent}<{from_st}> -> *{actor}
        task: "{task_id}" {{ difficulty: D3_Component, accuracy: Strict, risk: medium, domain: GovernanceAndLegal, category: ArchitectureDesign, sla_seconds: 1200 }}{clauses}
        ok: -> #{ent}<{to_st}>
        err: ?escalate -> #{ent}<{err_st}>"#,
                    ent = ent_id,
                    from_st = from_st,
                    actor = actor_id,
                    task_id = task_id,
                    clauses = clauses,
                    to_st = to_st,
                    err_st = err_st,
                );

                let policy = match tier {
                    WorkflowTier::Tier1LocalCraft => {
                        MorphogenesisApprovalPolicy::AutonomousAfterFormalProof
                    }
                    WorkflowTier::Tier2InterDepartmental => {
                        MorphogenesisApprovalPolicy::DualControlPeerAndSecurity
                    }
                    WorkflowTier::Tier3Constitutional => {
                        MorphogenesisApprovalPolicy::FounderSignatureRequired {
                            reason: "Tier 3 structural route requires Founder Ed25519 signature"
                                .to_string(),
                        }
                    }
                };

                Ok(MorphogenesisPlan {
                    proposal: WorkflowProposalRequest {
                        proposer: prop_id,
                        title: Self::sanitize_comment_or_str(title),
                        rationale: Self::sanitize_comment_or_str(rationale),
                        tier: tier.clone(),
                        entity: Some(ent_id.clone()),
                        // New states the route ends in (its ok or err target) are where work rests.
                        new_ends: clean_states.iter().filter(|s| **s == to_st || **s == err_st).cloned().collect(),
                        new_states: clean_states,
                        edl_fragment: frag,
                    },
                    approval_policy: policy,
                    kernel_injections: vec![(format!("#{}<{}>", ent_id, from_st), 1)],
                    registered_department: "EnterpriseWorkflow".to_string(),
                })
            }

            OrganismCapabilityRequest::OnboardExternalTool {
                tool_name,
                endpoint_url,
                department,
                owner_actor,
                spend_ledger,
                cost_usd,
                rationale,
            } => {
                let tool_id = Self::validate_edl_ident(tool_name, "tool_name")?;
                let trimmed_url = endpoint_url.trim();
                if !trimmed_url.starts_with("https://") && !trimmed_url.starts_with("http://") {
                    return Err(format!("INVALID_TOOL_URL: '{}'", endpoint_url));
                }
                let owner_id = Self::resolve_existing_actor(current_ast, owner_actor)?;
                let auditor_id = Self::resolve_existing_actor(current_ast, "security_officer")
                    .unwrap_or_else(|_| owner_id.clone());
                let ledger_id = Self::resolve_existing_ledger(current_ast, spend_ledger)?;
                let ent_id = format!("ToolIntegration_{}", tool_id);
                let dept_clean = Self::sanitize_comment_or_str(department);

                let frag = format!(
                    r#"    #entity {ent} {{ id: string, endpoint: string }}
    ~fsm #{ent}: [REQUESTED -> SANDBOX_VERIFIED -> ACTIVE_ONBOARDED -> QUARANTINED_REJECTED] end: [ACTIVE_ONBOARDED, QUARANTINED_REJECTED]

    #{ent}<REQUESTED> -> *{owner}
        task: "sandbox_test_{tool}" {{ difficulty: D2_Scoped, accuracy: Strict, risk: medium, domain: SiteReliability, category: AutomatedDiagnostics, sla_seconds: 900 }}
        spend: ${ledger} => {cost}
        ok: -> #{ent}<SANDBOX_VERIFIED>
        err: ?escalate -> #{ent}<QUARANTINED_REJECTED>

    #{ent}<SANDBOX_VERIFIED> -> *{auditor}
        task: "verify_ssrf_and_hmac_policy_{tool}" {{ difficulty: D3_Component, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }}
        ok: -> #{ent}<ACTIVE_ONBOARDED>
        err: ?escalate -> #{ent}<QUARANTINED_REJECTED>"#,
                    ent = ent_id,
                    owner = owner_id,
                    auditor = auditor_id,
                    tool = tool_id,
                    ledger = ledger_id,
                    cost = (*cost_usd).max(1),
                );

                Ok(MorphogenesisPlan {
                    proposal: WorkflowProposalRequest {
                        proposer: owner_id,
                        title: format!("Onboard External Tool Integration: {}", tool_id),
                        rationale: format!(
                            "{} (endpoint: {})",
                            Self::sanitize_comment_or_str(rationale),
                            Self::sanitize_comment_or_str(trimmed_url)
                        ),
                        tier: WorkflowTier::Tier1LocalCraft,
                        entity: None,
                        new_states: Vec::new(),
                        new_ends: Vec::new(),
                        edl_fragment: frag,
                    },
                    approval_policy: MorphogenesisApprovalPolicy::AutonomousAfterFormalProof,
                    kernel_injections: vec![(format!("#{}<REQUESTED>", ent_id), 1)],
                    registered_department: dept_clean,
                })
            }

            OrganismCapabilityRequest::RequestAutoLCodeChange {
                source_dept,
                reporter_actor,
                target_crate,
                summary,
            } => {
                let dept_clean = Self::sanitize_comment_or_str(source_dept);
                let rep_id = Self::resolve_existing_actor(current_ast, reporter_actor)?;
                let crate_clean = Self::validate_edl_ident(
                    &target_crate.replace('-', "_"),
                    "target_crate",
                )?;
                let prop = if current_ast.fsms.iter().any(|f| f.entity == "AutoLCodeModification") {
                    WorkflowProposalRequest {
                        proposer: rep_id,
                        title: format!("AutoL Core Workorder ({})", crate_clean),
                        rationale: Self::sanitize_comment_or_str(summary),
                        tier: WorkflowTier::Tier2InterDepartmental,
                        entity: None,
                        new_states: Vec::new(),
                        new_ends: Vec::new(),
                        edl_fragment: format!(
                            "    // Registered AutoL Core Workorder for crate {} from {}: {}",
                            crate_clean,
                            dept_clean,
                            Self::sanitize_comment_or_str(summary)
                        ),
                    }
                } else {
                    let ent = format!("AutoLWorkorder_{}", crate_clean);
                    let ledger_id = Self::resolve_existing_ledger(current_ast, "Treasury")?;
                    WorkflowProposalRequest {
                        proposer: rep_id.clone(),
                        title: format!("AutoL Core Workorder ({})", crate_clean),
                        rationale: Self::sanitize_comment_or_str(summary),
                        tier: WorkflowTier::Tier2InterDepartmental,
                        entity: None,
                        new_states: Vec::new(),
                        new_ends: Vec::new(),
                        edl_fragment: format!(
                            "    #entity {ent} {{ id: string }}\n    ~fsm #{ent}: [REPORTED -> VERIFIED_RESOLVED -> REJECTED_REVERTED] end: [VERIFIED_RESOLVED, REJECTED_REVERTED]\n    #{ent}<REPORTED> -> *{actor}\n        spend: ${ledger} => 50\n        ok: -> #{ent}<VERIFIED_RESOLVED>\n        err: ?escalate -> #{ent}<REJECTED_REVERTED>",
                            ent = ent,
                            actor = rep_id,
                            ledger = ledger_id
                        ),
                    }
                };
                let injections = if current_ast.fsms.iter().any(|f| f.entity == "DepartmentReport") {
                    vec![("#DepartmentReport<AUTOL_CODE_ESCALATED>".to_string(), 1)]
                } else if current_ast.fsms.iter().any(|f| f.entity == "AutoLCodeModification") {
                    vec![("#AutoLCodeModification<REPORTED>".to_string(), 1)]
                } else {
                    vec![(format!("#AutoLWorkorder_{}<REPORTED>", crate_clean), 1)]
                };

                Ok(MorphogenesisPlan {
                    proposal: prop,
                    approval_policy: MorphogenesisApprovalPolicy::DualControlPeerAndSecurity,
                    kernel_injections: injections,
                    registered_department: dept_clean,
                })
            }

            OrganismCapabilityRequest::Intent(synth_req) => {
                Self::compile_natural_language_intent(synth_req, current_ast)
            }
        }
    }

    /// An actor's own proposal: the EDL it wrote, classified by what it touches. Free text
    /// never decides structure.
    fn compile_natural_language_intent(
        req: &WorkflowSynthesizeRequest,
        _current_ast: &EnterpriseAst,
    ) -> Result<MorphogenesisPlan, String> {
        let proposer = Self::validate_edl_ident(&req.actor_id, "actor_id")?;
        let fragment = req
            .edl_fragment
            .as_deref()
            .filter(|f| !f.trim().is_empty())
            .ok_or("SYNTHESIS_NEEDS_EDL: intent text never decides structure; supply 'edl_fragment' (enterprise declarations) or a typed request (hire_human, spawn_worker_pod, charter_sub_department, add_workflow_route, onboard_external_tool)")?;
        let frag = parse_edl(&format!("@enterprise Proposal {{\n{fragment}\n}}"))
            .map_err(|e| format!("SYNTHESIS_INVALID_EDL: {e}"))?;
        let entity = req.entity.as_deref().map(|e| Self::validate_edl_ident(e, "entity")).transpose()?;
        let new_states = req
            .new_states
            .iter()
            .map(|st| Self::validate_edl_ident(st, "state"))
            .collect::<Result<Vec<_>, _>>()?;
        let tier = Self::classify(&frag);
        let approval_policy = match tier {
            WorkflowTier::Tier1LocalCraft => MorphogenesisApprovalPolicy::AutonomousAfterFormalProof,
            WorkflowTier::Tier2InterDepartmental => MorphogenesisApprovalPolicy::DualControlPeerAndSecurity,
            WorkflowTier::Tier3Constitutional => MorphogenesisApprovalPolicy::FounderSignatureRequired {
                reason: "the proposal changes money, policy, stewards or constitutions".to_string(),
            },
        };
        let title: String = Self::sanitize_comment_or_str(req.intent.lines().next().unwrap_or_default());
        Ok(MorphogenesisPlan {
            proposal: WorkflowProposalRequest {
                proposer,
                title,
                rationale: Self::sanitize_comment_or_str(&req.intent),
                tier,
                entity,
                new_ends: req.new_ends.iter().filter(|e| new_states.contains(e)).cloned().collect(),
                new_states,
                edl_fragment: fragment.trim().to_string(),
            },
            approval_policy,
            kernel_injections: Vec::new(),
            registered_department: req.department.clone().map(|d| Self::sanitize_comment_or_str(&d)).unwrap_or_default(),
        })
    }

    /// Tier by what a proposal declares: money arcs, guards, ledgers, policy, stewards or constitutions
    /// are constitutional; new seats are inter-departmental; workflow alone is local.
    fn classify(frag: &EnterpriseAst) -> WorkflowTier {
        let money = frag.transitions.iter().any(|t| !t.spends.is_empty() || !t.settles.is_empty() || !t.guards.is_empty());
        if money
            || !frag.ledgers.is_empty()
            || !frag.constitutions.is_empty()
            || frag.stewards.is_some()
            || !frag.policy.is_empty()
        {
            WorkflowTier::Tier3Constitutional
        } else if !frag.all_actors().is_empty() || !frag.holons.is_empty() {
            WorkflowTier::Tier2InterDepartmental
        } else {
            WorkflowTier::Tier1LocalCraft
        }
    }

    /// Synthesizes and formally verifies (parse + 4 compiler checks + Petri Net linker +
    /// Monte Carlo canary solvency check) a self-healing EDL workflow patch for an unknown failure.
    pub fn synthesize_verified_healing_patch(
        current_edl: &str,
        diagnosis: &AnomalyDiagnosticInput,
        generator: &dyn PatchSynthesisBackend,
    ) -> Result<(WorkflowProposalRequest, String, WorkflowCanaryReport, CyberneticPetriNet), crate::DesignError> {
        let current_ast = parse_edl(current_edl)
            .map_err(|e| crate::DesignError::Parse(format!("Failed to parse current EDL for healing synthesis: {}", e)))?;
        let proposal = generator
            .synthesize_patch(diagnosis, &current_ast)
            .map_err(crate::DesignError::Evolution)?;
        let (merged_edl, canary_report, net) = Self::evaluate_and_canary_test(current_edl, &proposal)?;
        Ok((proposal, merged_edl, canary_report, net))
    }

    /// Autonomous synthesis of formal EDL from high-level actor operational intent
    pub fn synthesize_from_intent(
        req: &WorkflowSynthesizeRequest,
        current_ast: &EnterpriseAst,
    ) -> Result<WorkflowProposalRequest, crate::DesignError> {
        Self::compile_natural_language_intent(req, current_ast)
            .map(|p| p.proposal)
            .map_err(crate::DesignError::Evolution)
    }

    /// Grafts the proposal (typed, proven: see [`crate::mutation::graft`]) and runs the digital
    /// twin canary on the result.
    pub fn evaluate_and_canary_test(
        current_edl: &str,
        proposal: &WorkflowProposalRequest,
    ) -> Result<(String, WorkflowCanaryReport, CyberneticPetriNet), crate::DesignError> {
        let (merged_edl, proven) =
            Self::graft(current_edl, proposal).map_err(crate::DesignError::Evolution)?;
        let net = proven.net;

        let sim_res = run_cybernetic_monte_carlo(&net, 100, 30.0);

        let canary_report = WorkflowCanaryReport {
            passed: sim_res.survival_rate_pct >= 99.9,
            timelines_run: sim_res.total_runs,
            survival_rate_pct: sim_res.survival_rate_pct,
            mean_ending_treasury: sim_res.mean_ending_treasury,
            completed_transitions: sim_res.total_completed_transitions as usize,
            formal_verification: format!(
                "PASSED parse, every checker pass and link. {} places, {} transitions, {} controllers. Solvency: {:.2}%.",
                net.places.len(),
                net.transitions.len(),
                net.controllers.len(),
                sim_res.survival_rate_pct
            ),
        };

        if !canary_report.passed {
            return Err(crate::DesignError::CanaryRejected {
                survival_rate_pct: format!("{:.2}", canary_report.survival_rate_pct),
                threshold_pct: "99.90".to_string(),
            });
        }

        Ok((merged_edl, canary_report, net))
    }

    /// Merges a proposal into the design through the typed graft; the result is proven.
    pub fn merge_proposal_into_edl(
        current_edl: &str,
        proposal: &WorkflowProposalRequest,
    ) -> Result<String, crate::DesignError> {
        Self::graft(current_edl, proposal)
            .map(|(edl, _)| edl)
            .map_err(crate::DesignError::Evolution)
    }

    fn graft(current_edl: &str, proposal: &WorkflowProposalRequest) -> Result<(String, crate::mutation::Proven), String> {
        let note = [
            format!("Evolved workflow: {}", proposal.title),
            format!("Proposer: {} | Tier: {:?}", proposal.proposer, proposal.tier),
            format!("Rationale: {}", proposal.rationale),
        ];
        crate::mutation::graft(
            current_edl,
            proposal.entity.as_deref(),
            &proposal.new_states,
            &proposal.new_ends,
            &proposal.edl_fragment,
            &note,
        )
        .map_err(|e| format!("Proposal failed verification: {e}"))
    }
}
