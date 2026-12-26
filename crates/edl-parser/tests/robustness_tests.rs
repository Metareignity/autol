//! Hostile-input robustness: the parser must return Err (never panic) on malformed source.

use edl_parser::parse_edl;

const CORPUS: [&str; 3] = [
    include_str!("../../../examples/micro_software_corp.edl"),
    include_str!("../../../examples/cybernetic_corp.edl"),
    include_str!("../../../templates/saas_company.edl"),
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const ALPHABET: &[char] = &[
    '{', '}', '<', '>', '[', ']', '(', ')', ':', ',', '.', '-', '>', '$', '#', '*', '~', '!', '^', '%', '@',
    '"', '\\', '\n', ' ', '0', '9', '\u{e9}', '\u{0}', '\u{202e}', '\u{1f600}',
];

fn mutate(src: &str, rng: &mut Rng) -> String {
    let mut chars: Vec<char> = src.chars().collect();
    for _ in 0..1 + rng.below(8) {
        let len = chars.len();
        match rng.below(4) {
            0 if len > 0 => {
                chars.remove(rng.below(len));
            }
            1 => {
                let c = ALPHABET[rng.below(ALPHABET.len())];
                chars.insert(rng.below(len + 1), c);
            }
            2 if len > 1 => {
                let (a, b) = (rng.below(len), rng.below(len));
                chars.swap(a, b);
            }
            _ => chars.truncate(rng.below(len + 1)),
        }
    }
    chars.into_iter().collect()
}

#[test]
fn corpus_files_parse() {
    for src in CORPUS {
        parse_edl(src).expect("corpus file is valid EDL");
    }
}

#[test]
fn random_mutations_never_panic() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for i in 0..3_000 {
        let src = CORPUS[i % CORPUS.len()];
        let mutated = mutate(src, &mut rng);
        // Ok or Err are both acceptable; a panic fails the test.
        let _ = parse_edl(&mutated);
    }
}

#[test]
fn degenerate_inputs_are_rejected_cleanly() {
    for src in ["", " ", "@", "@enterprise", "@enterprise X {", "}", "\u{0}", "@enterprise X { $ledger }"] {
        assert!(parse_edl(src).is_err(), "{:?} should not parse", src);
    }
}

#[test]
fn oversized_source_and_deep_holon_nesting_are_rejected_safely() {
    let huge = format!(
        "@enterprise Big {{ {} }}",
        " ".repeat(edl_parser::MAX_EDL_SOURCE_BYTES + 16)
    );
    assert!(matches!(
        parse_edl(&huge),
        Err(edl_parser::ParseError::SourceTooLarge { .. })
    ));

    let depth = edl_parser::MAX_HOLON_DEPTH + 10;
    let mut nested = String::from("@enterprise Deep {\n");
    for i in 0..depth {
        nested.push_str(&format!("@holon H{i} (in: []) (out: []) {{\n"));
    }
    for _ in 0..depth {
        nested.push_str("}\n");
    }
    nested.push_str("}\n");

    assert!(matches!(
        parse_edl(&nested),
        Err(edl_parser::ParseError::NestingTooDeep { .. })
    ));

    // Mentioning "@holon" inside a string literal or comment must NOT trigger depth limit.
    let mut benign = String::from("@enterprise Comments {\n");
    for _ in 0..depth {
        benign.push_str("// @holon Fake { \n");
    }
    benign.push_str("$ledger Cash<USD> { init: 100, floor: 0 }\n}\n");
    assert!(parse_edl(&benign).is_ok());
}

#[test]
fn corpus_roundtrip_format_is_idempotent() {
    for src in CORPUS {
        let ast1 = parse_edl(src).expect("initial parse");
        let fmt1 = ast1.to_edl();
        let ast2 = parse_edl(&fmt1).expect("reparse formatted");
        let fmt2 = ast2.to_edl();
        assert_eq!(fmt1, fmt2, "formatter must be idempotent across corpus");
    }
}
