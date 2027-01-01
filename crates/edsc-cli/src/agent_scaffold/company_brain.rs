#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftComplianceCheck {
    pub allowed: bool,
    pub matched_bans: Vec<String>,
}

/// Renders the universal `.autol/company.md` Company Brain template for any company or idea.
pub fn company_brain_template(enterprise_name: &str) -> String {
    format!(
        r#"# Company Brain — {enterprise_name}

> Universal grounding file for every `*ai`, `*machine`, and `*human` actor in `.autol/`.
> Edit freely; `edsc` never overwrites an existing `company.md`.

## 1. One-Line Idea & Business Model
- **Name:** {enterprise_name}
- **Model:** (SaaS | Productized Agency | E-Commerce | Media/Newsletter | Marketplace | Consulting | Local Service | ML Lab | Custom)
- **Idea:** Describe in one sentence what you sell and the painful problem it eliminates.

## 2. Ideal Customer Profile (ICP)
- **Who buys:** (Role, company size, niche, or consumer segment)
- **Trigger moment:** When do they urgently look for this?
- **Where to reach them:** (Search, X/LinkedIn, GitHub, Reddit, partnerships, cold email, referrals)

## 3. Offer & Pricing
- **Core offer:** What exact outcome is delivered?
- **Price & billing:** (One-time | Monthly | Usage | Retainer | Merchant of Record recommended for global tax)
- **Guarantee / refund policy:** Plain-language terms.

## 4. Brand Voice & Positioning
- **Tone:** Direct, honest, concrete, zero hype.
- **Proof points:** Link only real verified outcomes (never invent testimonials or revenue).

## 5. Hard Bans (Enforced by ComplianceGate)
<!-- One banned phrase or claim per bullet. Used by ComplianceGate to block unsafe drafts. -->
- guaranteed ROI
- fake testimonial
- 100% risk-free
- unverified revenue claim

## 6. Fulfillment & Quality Bar (Checked by QualityVerifier)
- **Acceptance criteria:** What must be true before delivery or `@egress` fires?
- **Escalation rule:** Any spend above threshold, refund dispute, legal question, or missing context escalates to `*human PrincipalSteward`.

## 7. Validation Gate ($ValidationBudget)
- **Budget cap:** `$ValidationBudget` (default 100 units)
- **Kill / pivot criteria:** If budget hits floor or 14 days pass with 0 live external payments, pause outreach and escalate `KILL_OR_PIVOT`.

## 8. FAQ & Common Objections
- **Objection 1:** ...
- **Objection 2:** ...

## 9. Rolling Lessons (Updated From Escalations & Evolution Trials)
- (Append concise lessons learned from real customer replies, failed tasks, and kept evolution trials.)
"#
    )
}

/// Parses bullet items under `## 5. Hard Bans` from `.autol/company.md`.
pub fn parse_company_hard_bans(company_md: &str) -> Vec<String> {
    let mut in_bans = false;
    let mut bans = Vec::new();
    for raw in company_md.lines() {
        let line = raw.trim();
        if line.starts_with("## ") {
            in_bans = line.to_ascii_lowercase().contains("hard bans");
            continue;
        }
        if !in_bans || line.starts_with("<!--") || line.is_empty() {
            continue;
        }
        if let Some(item) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            let clean = item.trim();
            if !clean.is_empty() {
                bans.push(clean.to_string());
            }
        }
    }
    bans
}

/// Checks an outbound draft against the hard-ban phrases declared in `.autol/company.md`.
pub fn check_draft_against_company_brain(company_md: &str, draft: &str) -> DraftComplianceCheck {
    let lower_draft = draft.to_ascii_lowercase();
    let matched_bans: Vec<String> = parse_company_hard_bans(company_md)
        .into_iter()
        .filter(|ban| lower_draft.contains(&ban.to_ascii_lowercase()))
        .collect();
    DraftComplianceCheck {
        allowed: matched_bans.is_empty(),
        matched_bans,
    }
}
