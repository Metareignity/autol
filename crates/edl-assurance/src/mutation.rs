use crate::error::AssuranceError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMutant {
    pub file_path: String,
    pub line_number: usize,
    pub original_token: String,
    pub mutated_token: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MutationReport {
    pub total_mutants: usize,
    pub killed_mutants: usize,
    pub surviving_mutants: usize,
    pub mutation_score: f64,
    pub survivors: Vec<SourceMutant>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MutationSieveEngine;

impl MutationSieveEngine {
    /// Discovers all possible deterministic single-point AST/syntactic mutations in Rust source code.
    pub fn generate_mutants(file_path: &str, source_code: &str) -> Vec<(SourceMutant, String)> {
        let mut mutants = Vec::new();
        let lines: Vec<&str> = source_code.lines().collect();

        for (line_idx, line) in lines.iter().enumerate() {
            let line_num = line_idx + 1;
            let trimmed = line.trim();

            // Skip comments and attributes
            if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("#[") {
                continue;
            }

            // Mutation 1: Arithmetic Inversion (+ <-> -, * <-> /)
            if let Some(mutated_line) = Self::mutate_binary_op(line, "+", "-") {
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated_line;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "+".to_string(),
                        mutated_token: "-".to_string(),
                        description: format!("Invert binary operator '+' to '-' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            } else if let Some(mutated_line) = Self::mutate_binary_op(line, "-", "+") {
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated_line;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "-".to_string(),
                        mutated_token: "+".to_string(),
                        description: format!("Invert binary operator '-' to '+' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            }

            if let Some(mutated_line) = Self::mutate_binary_op(line, "*", "/") {
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated_line;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "*".to_string(),
                        mutated_token: "/".to_string(),
                        description: format!("Invert binary operator '*' to '/' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            }

            // Mutation 2: Relational Boundary Inversion (>= <-> <, <= <-> >, == <-> !=)
            if line.contains(">=") {
                let mutated = line.replacen(">=", "<", 1);
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: ">=".to_string(),
                        mutated_token: "<".to_string(),
                        description: format!("Invert boundary '>=' to '<' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            } else if line.contains("<=") {
                let mutated = line.replacen("<=", ">", 1);
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "<=".to_string(),
                        mutated_token: ">".to_string(),
                        description: format!("Invert boundary '<=' to '>' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            } else if line.contains("==") {
                let mutated = line.replacen("==", "!=", 1);
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "==".to_string(),
                        mutated_token: "!=".to_string(),
                        description: format!("Invert equality '==' to '!=' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            }

            // Mutation 3: Boolean Constant Inversion (true <-> false)
            if line.contains("true") && !line.contains("assert!(true)") {
                let mutated = line.replacen("true", "false", 1);
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "true".to_string(),
                        mutated_token: "false".to_string(),
                        description: format!("Invert boolean literal 'true' to 'false' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            } else if line.contains("false") {
                let mutated = line.replacen("false", "true", 1);
                let mut mutant_source = lines.clone();
                mutant_source[line_idx] = &mutated;
                mutants.push((
                    SourceMutant {
                        file_path: file_path.to_string(),
                        line_number: line_num,
                        original_token: "false".to_string(),
                        mutated_token: "true".to_string(),
                        description: format!("Invert boolean literal 'false' to 'true' on line {}", line_num),
                    },
                    mutant_source.join("\n"),
                ));
            }
        }

        mutants
    }

    /// Safely mutates binary arithmetic operators surrounded by whitespace
    fn mutate_binary_op(line: &str, target: &str, replacement: &str) -> Option<String> {
        let pattern = format!(" {} ", target);
        if line.contains(&pattern) {
            let repl = format!(" {} ", replacement);
            Some(line.replacen(&pattern, &repl, 1))
        } else {
            None
        }
    }

    /// Evaluates test runner results across all mutants.
    /// A mutant is KILLED if the test runner fails (test_passed == false).
    /// A mutant SURVIVED if the test runner still passes (test_passed == true), exposing hollow test coverage.
    pub fn evaluate_sieve<F>(
        mutants: &[(SourceMutant, String)],
        mut test_runner: F,
        min_score: f64,
    ) -> Result<MutationReport, AssuranceError>
    where
        F: FnMut(&SourceMutant, &str) -> bool,
    {
        if mutants.is_empty() {
            return Ok(MutationReport {
                total_mutants: 0,
                killed_mutants: 0,
                surviving_mutants: 0,
                mutation_score: 1.0,
                survivors: Vec::new(),
            });
        }

        let mut killed = 0;
        let mut survivors = Vec::new();

        for (mutant, mutated_code) in mutants {
            let tests_passed = test_runner(mutant, mutated_code);
            if tests_passed {
                // The tests STILL passed on corrupted code -> Mutant survived!
                survivors.push(mutant.clone());
            } else {
                // The tests caught the bug and failed -> Mutant killed!
                killed += 1;
            }
        }

        let total = mutants.len();
        let score = killed as f64 / total as f64;

        if score < min_score {
            Err(AssuranceError::MutationScoreDeficit {
                score_bps: (score * 10_000.0).round() as u32,
                threshold_bps: (min_score * 10_000.0).round() as u32,
                survived: survivors.len(),
            })
        } else {
            Ok(MutationReport {
                total_mutants: total,
                killed_mutants: killed,
                surviving_mutants: survivors.len(),
                mutation_score: score,
                survivors,
            })
        }
    }
}
