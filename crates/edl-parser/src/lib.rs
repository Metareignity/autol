#![forbid(unsafe_code)]

use pest_derive::Parser;

#[derive(Parser, Debug)]
#[grammar = "edl.pest"]
pub struct EdlParser;


pub mod error;
pub mod parser;
pub use error::ParseError;
pub use parser::{parse_edl, MAX_EDL_SOURCE_BYTES, MAX_HOLON_DEPTH};

