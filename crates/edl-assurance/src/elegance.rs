use crate::error::AssuranceError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Quantitative evaluation of code elegance, algorithmic information compression, and cognitive complexity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeEleganceReport {
    pub raw_bytes: usize,
    pub distinct_tokens: usize,
    pub cyclomatic_complexity: u32,
    pub max_nesting_depth: u32,
    pub birkhoff_score: u32,
    pub is_acceptable: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CodeEleganceSieve;

impl CodeEleganceSieve {
    /// Evaluates candidate Rust source code against Birkhoff's Aesthetic Order/Complexity metric
    /// and whole-snippet cyclomatic branching boundaries.
    pub fn evaluate(
        source_code: &str,
        min_birkhoff_score: u32,
        max_cyclomatic: u32,
    ) -> Result<CodeEleganceReport, AssuranceError> {
        Self::evaluate_internal(source_code, min_birkhoff_score, max_cyclomatic, false)
    }

    /// Evaluates multi-function Rust workspace modules against Birkhoff's Aesthetic Order metric
    /// and **per-function** cyclomatic branching boundaries so clean decomposition into small
    /// functions is rewarded rather than penalized by total file size.
    pub fn evaluate_modular(
        source_code: &str,
        min_birkhoff_score: u32,
        max_cyclomatic_per_fn: u32,
    ) -> Result<CodeEleganceReport, AssuranceError> {
        Self::evaluate_internal(source_code, min_birkhoff_score, max_cyclomatic_per_fn, true)
    }

    fn is_fn_signature_line(trimmed: &str) -> bool {
        let prefixes = [
            "fn ",
            "pub fn ",
            "pub(crate) fn ",
            "pub(super) fn ",
            "async fn ",
            "pub async fn ",
            "pub(crate) async fn ",
            "unsafe fn ",
            "pub unsafe fn ",
            "const fn ",
            "pub const fn ",
        ];
        prefixes.iter().any(|p| trimmed.starts_with(p))
    }

    fn evaluate_internal(
        source_code: &str,
        min_birkhoff_score: u32,
        max_cyclomatic: u32,
        per_function: bool,
    ) -> Result<CodeEleganceReport, AssuranceError> {
        let raw_bytes = source_code.len();
        if raw_bytes == 0 {
            return Ok(CodeEleganceReport {
                raw_bytes: 0,
                distinct_tokens: 0,
                cyclomatic_complexity: 0,
                max_nesting_depth: 0,
                birkhoff_score: 10_000,
                is_acceptable: true,
            });
        }

        // 1. Compute Distinct Token Vocabulary (Algorithmic Information Density)
        let mut tokens = HashSet::new();
        for word in source_code.split_whitespace() {
            let clean = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            if !clean.is_empty() {
                tokens.insert(clean.to_string());
            }
        }
        let distinct_tokens = tokens.len();

        // 2. Compute Cyclomatic Complexity (whole-file or max per-function) & Nesting Depth
        let keywords = ["if ", "else if ", "match ", "while ", "for ", "&&", "||", "?"];
        let mut whole_file_cyc: u32 = 1;
        let mut max_nesting: u32 = 0;
        let mut current_brace_depth: u32 = 0;

        let mut fn_count: usize = 0;
        let mut worst_fn_cyc: u32 = 1;
        let mut awaiting_fn_body = false;
        let mut fn_entry_depth: Option<u32> = None;
        let mut cur_fn_cyc: u32 = 1;

        for line in source_code.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with("/*") {
                continue;
            }

            if per_function && fn_entry_depth.is_none() && Self::is_fn_signature_line(trimmed) {
                awaiting_fn_body = true;
            }

            let mut line_branches: u32 = 0;
            for kw in keywords {
                if trimmed.contains(kw) {
                    line_branches += 1;
                }
            }
            whole_file_cyc += line_branches;
            if fn_entry_depth.is_some() {
                cur_fn_cyc += line_branches;
            }

            for ch in trimmed.chars() {
                if ch == '{' {
                    if awaiting_fn_body && fn_entry_depth.is_none() {
                        fn_entry_depth = Some(current_brace_depth);
                        cur_fn_cyc = 1 + line_branches;
                        fn_count += 1;
                        awaiting_fn_body = false;
                    }
                    current_brace_depth += 1;
                    if current_brace_depth > max_nesting {
                        max_nesting = current_brace_depth;
                    }
                } else if ch == '}' && current_brace_depth > 0 {
                    current_brace_depth -= 1;
                    if let Some(entry_d) = fn_entry_depth {
                        if current_brace_depth == entry_d {
                            worst_fn_cyc = worst_fn_cyc.max(cur_fn_cyc);
                            fn_entry_depth = None;
                            cur_fn_cyc = 1;
                        }
                    }
                }
            }
        }

        if fn_entry_depth.is_some() {
            worst_fn_cyc = worst_fn_cyc.max(cur_fn_cyc);
        }

        let reported_cyclomatic = if per_function && fn_count > 0 {
            worst_fn_cyc
        } else {
            whole_file_cyc
        };

        // 3. Compute Birkhoff Aesthetic Measure:
        // M = (distinct_tokens * 10,000) / (cyclomatic * 10 + max_nesting * 5 + 1)
        let denominator = (reported_cyclomatic * 10 + max_nesting * 5 + 1) as u64;
        let numerator = (distinct_tokens as u64) * 10_000;
        let birkhoff_score = (numerator / denominator) as u32;

        let acceptable =
            birkhoff_score >= min_birkhoff_score && reported_cyclomatic <= max_cyclomatic;

        if !acceptable {
            Err(AssuranceError::CodeEleganceDeficit {
                birkhoff_score,
                min_score: min_birkhoff_score,
                cyclomatic: reported_cyclomatic,
                max_cyclomatic,
            })
        } else {
            Ok(CodeEleganceReport {
                raw_bytes,
                distinct_tokens,
                cyclomatic_complexity: reported_cyclomatic,
                max_nesting_depth: max_nesting,
                birkhoff_score,
                is_acceptable: true,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_modular_rewards_decomposition_and_rejects_monolith_fn() {
        let mut modular_file = String::new();
        for idx in 0..12 {
            modular_file.push_str(&format!(
                "pub fn check_rule_{i}(val: i32) -> i32 {{\n    if val > {i} && val < {u} {{ val + 1 }} else {{ val }}\n}}\n",
                i = idx,
                u = idx + 10
            ));
        }
        // Whole-file complexity is 12 * 2 + 1 = 25, test with tight per-fn limit 6
        assert!(CodeEleganceSieve::evaluate(&modular_file, 50, 6).is_err());
        assert!(CodeEleganceSieve::evaluate_modular(&modular_file, 50, 6).is_ok());

        let mut giant_fn = String::from("pub fn giant_monolith(x: i32) -> i32 {\n");
        for i in 0..12 {
            giant_fn.push_str(&format!("    if x == {} && x > 0 {{ return {}; }}\n", i, i));
        }
        giant_fn.push_str("    0\n}\n");
        assert!(CodeEleganceSieve::evaluate_modular(&giant_fn, 50, 6).is_err());
    }
}
