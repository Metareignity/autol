use edl_ast::EnterpriseAst;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Specification for a Gitea Organization matching an EDL `@enterprise`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaOrgSpec {
    pub username: String,
    pub full_name: String,
    pub description: String,
}

/// Specification for a Gitea Team matching an EDL actor `team: "..."` squad.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaTeamSpec {
    pub name: String,
    pub description: String,
    pub permission: String,
    pub units: Vec<String>,
}

/// Specification for a Gitea Bot User matching an EDL `*ai` or `*machine` role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaUserSpec {
    pub username: String,
    pub full_name: String,
    pub email: String,
    pub role_level: String,
    pub is_bot: bool,
    pub min_workers: u32,
    pub max_workers: u32,
    pub driver: String,
}

/// Membership binding an actor bot user to a specific team.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaMembershipSpec {
    pub team_name: String,
    pub username: String,
}

/// Deterministic synchronization plan mapping EDL actors, teams, and enterprises to Gitea.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaSyncPlan {
    pub org: GiteaOrgSpec,
    pub teams: Vec<GiteaTeamSpec>,
    pub bot_users: Vec<GiteaUserSpec>,
    pub memberships: Vec<GiteaMembershipSpec>,
}

/// Summary report returned after synchronization planning or execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaSyncSummary {
    pub org_name: String,
    pub teams_synced: Vec<String>,
    pub bot_users_synced: Vec<String>,
    pub memberships_synced: Vec<String>,
    pub dry_run: bool,
}

/// Headless Engine responsible for 1:1 synchronization between EDL topologies and Gitea.
#[derive(Debug, Default)]
pub struct GiteaSyncEngine;

impl GiteaSyncEngine {
    pub fn new() -> Self {
        Self
    }

    /// Converts an EnterpriseAst into a canonical Gitea synchronization plan.
    pub fn plan_sync(&self, ast: &EnterpriseAst) -> GiteaSyncPlan {
        let org_username = sanitize_slug(&ast.name);
        let org = GiteaOrgSpec {
            username: org_username.clone(),
            full_name: ast.name.clone(),
            description: format!("Autonomous Enterprise Organization for {}", ast.name),
        };

        // Extract unique teams
        let mut team_names = BTreeSet::new();
        for actor in &ast.actors {
            if let Some(ref t) = actor.team {
                team_names.insert(t.clone());
            } else {
                team_names.insert("General / Operations".to_string());
            }
        }

        let mut teams = Vec::new();
        for tname in team_names {
            let team_slug = sanitize_slug(&tname);
            teams.push(GiteaTeamSpec {
                name: team_slug,
                description: format!("Squad: {}", tname),
                permission: "write".to_string(),
                units: vec![
                    "repo.code".to_string(),
                    "repo.issues".to_string(),
                    "repo.pulls".to_string(),
                    "repo.releases".to_string(),
                ],
            });
        }

        let mut bot_users = Vec::new();
        let mut memberships = Vec::new();

        for actor in &ast.actors {
            let username = format!("bot_{}", sanitize_slug(&actor.name));
            let team_display = actor
                .team
                .clone()
                .unwrap_or_else(|| "General / Operations".to_string());
            let team_slug = sanitize_slug(&team_display);
            let level_str = actor.level.clone().unwrap_or_else(|| "L3".to_string());
            let scale_policy = actor.effective_scale_policy();

            let user = GiteaUserSpec {
                username: username.clone(),
                full_name: format!("{} (Autonomous Role)", actor.name),
                email: format!("{}@{}.local", username, org_username),
                role_level: level_str,
                is_bot: true,
                min_workers: scale_policy.min_workers,
                max_workers: scale_policy.max_workers,
                driver: actor.driver.clone(),
            };
            bot_users.push(user);

            memberships.push(GiteaMembershipSpec {
                team_name: team_slug,
                username,
            });
        }

        GiteaSyncPlan {
            org,
            teams,
            bot_users,
            memberships,
        }
    }

    /// Executes sync planning in dry-run mode, producing a verified summary of objects synchronized.
    pub fn execute_dry_run(&self, plan: &GiteaSyncPlan) -> GiteaSyncSummary {
        GiteaSyncSummary {
            org_name: plan.org.username.clone(),
            teams_synced: plan.teams.iter().map(|t| t.name.clone()).collect(),
            bot_users_synced: plan.bot_users.iter().map(|u| u.username.clone()).collect(),
            memberships_synced: plan
                .memberships
                .iter()
                .map(|m| format!("{}:{}", m.team_name, m.username))
                .collect(),
            dry_run: true,
        }
    }

    /// Emits idempotent Gitea curl/REST CLI API scripts for automation pipelines.
    pub fn generate_curl_script(
        &self,
        plan: &GiteaSyncPlan,
        gitea_url: &str,
        token: &str,
    ) -> String {
        let mut script = String::new();
        script.push_str("#!/bin/sh\nset -e\n");
        script.push_str(&format!(
            "# Gitea Auto-Provisioning Script for {}\n",
            plan.org.username
        ));
        // 1. Create Org
        script.push_str(&format!(
            "curl -s -X POST \"{}/api/v1/orgs\" -H \"Authorization: token {}\" -H \"Content-Type: application/json\" -d '{{\"username\": \"{}\", \"full_name\": \"{}\", \"description\": \"{}\"}}'\n",
            gitea_url, token, plan.org.username, plan.org.full_name, plan.org.description
        ));
        // 2. Create Teams
        for t in &plan.teams {
            script.push_str(&format!(
                "curl -s -X POST \"{}/api/v1/orgs/{}/teams\" -H \"Authorization: token {}\" -H \"Content-Type: application/json\" -d '{{\"name\": \"{}\", \"description\": \"{}\", \"permission\": \"{}\", \"units\": [\"repo.code\",\"repo.issues\",\"repo.pulls\"]}}'\n",
                gitea_url, plan.org.username, token, t.name, t.description, t.permission
            ));
        }
        // 3. Create Users
        for u in &plan.bot_users {
            script.push_str(&format!(
                "curl -s -X POST \"{}/api/v1/admin/users\" -H \"Authorization: token {}\" -H \"Content-Type: application/json\" -d '{{\"username\": \"{}\", \"full_name\": \"{}\", \"email\": \"{}\", \"must_change_password\": false}}'\n",
                gitea_url, token, u.username, u.full_name, u.email
            ));
        }
        script
    }
}

pub fn sanitize_slug(input: &str) -> String {
    let lower = input.to_lowercase();
    let mut out = String::new();
    let mut prev_dash = false;
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edl_ast::{ActorDecl, ActorKind, DistBlock, DistSpec, RoleScalePolicy};

    fn sample_enterprise() -> EnterpriseAst {
        EnterpriseAst {
            name: "AutoSaas Corp".to_string(),
            ledgers: Vec::new(),
            entities: Vec::new(),
            fsms: Vec::new(),
            constitutions: Vec::new(),
            probes: Vec::new(),
            registers: Vec::new(),
            controllers: Vec::new(),
            actors: vec![
                ActorDecl {
                    name: "SeniorDev".to_string(),
                    kind: ActorKind::Ai,
                    driver: "claude-code".to_string(),
                    headcount: 1,
                    wage_daily: 45,
                    level: Some("L5".to_string()),
                    shifts: 1,
                    dist: DistBlock {
                        latency: DistSpec::LogNormal {
                            mu: 1.0,
                            sigma: 0.1,
                        },
                        pass: DistSpec::Beta {
                            alpha: 95.0,
                            beta: 5.0,
                        },
                        cost: DistSpec::Gamma {
                            shape: 1.0,
                            scale: 1.0,
                        },
                    },
                    line: 1,
                    allow_tools: Vec::new(),
                    deny_tools: Vec::new(),
                    workspace: None,
                    persistence: false,
                    spend_cap: None,
                    contract: None,
                    skills: Vec::new(),
                    accounts: Vec::new(),
                    team: Some("R&D / Core Platform".to_string()),
                    scope: Vec::new(),
                    reports_to: None,
                    evolution: None,
                    scale_policy: Some(RoleScalePolicy {
                        min_workers: 0,
                        max_workers: 8,
                        target_batch_size: 2.0,
                        scale_up_step: 2,
                        cooldown_sec: 180.0,
                        signal: None,
                        max_spend_rate_hourly_usd: None,
                    }),
                },
                ActorDecl {
                    name: "SecurityOfficer".to_string(),
                    kind: ActorKind::Ai,
                    driver: "codex-security".to_string(),
                    headcount: 1,
                    wage_daily: 60,
                    level: Some("L6".to_string()),
                    shifts: 1,
                    dist: DistBlock {
                        latency: DistSpec::LogNormal {
                            mu: 1.0,
                            sigma: 0.1,
                        },
                        pass: DistSpec::Beta {
                            alpha: 98.0,
                            beta: 2.0,
                        },
                        cost: DistSpec::Gamma {
                            shape: 1.0,
                            scale: 1.0,
                        },
                    },
                    line: 2,
                    allow_tools: Vec::new(),
                    deny_tools: Vec::new(),
                    workspace: None,
                    persistence: false,
                    spend_cap: None,
                    contract: None,
                    skills: Vec::new(),
                    accounts: Vec::new(),
                    team: Some("SecOps / Trust".to_string()),
                    scope: Vec::new(),
                    reports_to: None,
                    evolution: None,
                    scale_policy: None,
                },
            ],
            transitions: Vec::new(),
            mutations: Vec::new(),
            holons: Vec::new(),
            port_wires: Vec::new(),
            lifecycle: Vec::new(),
            niches: Vec::new(),
            stewards: None,
            blind_spots: None,
            fair_pay: None,
            revocations: Vec::new(),
            cost_exceptions_to: None,
            policy: Default::default(),
            schedules: Vec::new(),
            channels: Vec::new(),
            senses: Vec::new(),
            priority: Vec::new(),
            ingress: Vec::new(),
            egress: Vec::new(),
            decisions: Vec::new(),
            compliance_profiles: Vec::new(),
            line: 1,
        }
    }

    #[test]
    fn test_gitea_sync_planning_from_ast() {
        let ast = sample_enterprise();
        let engine = GiteaSyncEngine::new();
        let plan = engine.plan_sync(&ast);

        assert_eq!(plan.org.username, "autosaas-corp");
        assert_eq!(plan.teams.len(), 2);
        assert_eq!(plan.bot_users.len(), 2);
        assert_eq!(plan.memberships.len(), 2);

        let dev_bot = plan
            .bot_users
            .iter()
            .find(|u| u.username == "bot_seniordev")
            .expect("SeniorDev bot user");
        assert_eq!(dev_bot.min_workers, 0);
        assert_eq!(dev_bot.max_workers, 8);
        assert_eq!(dev_bot.email, "bot_seniordev@autosaas-corp.local");

        let summary = engine.execute_dry_run(&plan);
        assert_eq!(summary.org_name, "autosaas-corp");
        assert!(summary.dry_run);
        assert_eq!(summary.bot_users_synced.len(), 2);

        let curl_script =
            engine.generate_curl_script(&plan, "http://localhost:3000", "dummy-token");
        assert!(curl_script.contains("curl -s -X POST \"http://localhost:3000/api/v1/orgs\""));
        assert!(curl_script.contains("autosaas-corp"));
        assert!(curl_script.contains("bot_seniordev"));
    }
}
