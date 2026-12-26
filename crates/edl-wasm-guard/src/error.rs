use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum WasmGuardError {
    #[error("Wasm engine initialization error: {0}")]
    EngineInit(String),
    #[error("Wasm module compilation error: {0}")]
    ModuleCompilation(String),
    #[error("Wasm execution trap: {0}")]
    Trap(String),
    #[error("Wasm guard error: {0}")]
    General(String),
}

impl From<String> for WasmGuardError {
    fn from(s: String) -> Self {
        WasmGuardError::General(s)
    }
}

impl From<&str> for WasmGuardError {
    fn from(s: &str) -> Self {
        WasmGuardError::General(s.to_string())
    }
}

impl From<WasmGuardError> for String {
    fn from(e: WasmGuardError) -> Self {
        e.to_string()
    }
}
