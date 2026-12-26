#![forbid(unsafe_code)]

pub mod error;
pub use error::WasmGuardError;

/// Default per-call WebAssembly execution fuel cap for constitution checks.
pub const DEFAULT_FUEL_LIMIT: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmDecision {
    Permit,
    SolvencyFloorBreached,          // WASM_TRAP_01
    AdversarialSeparationViolation, // WASM_TRAP_02
}

pub struct WasmConstitutionEngine {
    engine: wasmtime::Engine,
    module: wasmtime::Module,
    pub solvency_floor: i64,
}

impl std::fmt::Debug for WasmConstitutionEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmConstitutionEngine")
            .field("solvency_floor", &self.solvency_floor)
            .finish()
    }
}

impl WasmConstitutionEngine {
    pub fn compile_laws(solvency_floor: i64) -> Result<Self, WasmGuardError> {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        config.cranelift_nan_canonicalization(true);
        config.wasm_relaxed_simd(false);
        config.wasm_simd(false);
        config.wasm_memory64(false);

        let engine = wasmtime::Engine::new(&config)
            .map_err(|e| WasmGuardError::EngineInit(e.to_string()))?;

        let wat = format!(
            r#"(module
  (func $check_floor (export "check_tx_floor") (param $bal i64) (param $spend i64) (param $floor i64) (param $b_drv i32) (param $a_drv i32) (result i32)
    (if (i64.lt_s (i64.sub (local.get $bal) (local.get $spend)) (local.get $floor))
      (then
        (return (i32.const 1))
      )
    )
    (if (i32.and (i32.ne (local.get $b_drv) (i32.const 0)) (i32.eq (local.get $b_drv) (local.get $a_drv)))
      (then
        (return (i32.const 2))
      )
    )
    (i32.const 0)
  )
  (func (export "check_tx") (param $bal i64) (param $spend i64) (param $b_drv i32) (param $a_drv i32) (result i32)
    (call $check_floor (local.get $bal) (local.get $spend) (i64.const {}) (local.get $b_drv) (local.get $a_drv))
  )
)"#,
            solvency_floor
        );

        let module = wasmtime::Module::new(&engine, wat)
            .map_err(|e| WasmGuardError::ModuleCompilation(e.to_string()))?;
        Ok(Self {
            engine,
            module,
            solvency_floor,
        })
    }

    fn new_sandboxed_store(
        &self,
        fuel_limit: u64,
    ) -> Result<wasmtime::Store<wasmtime::StoreLimits>, WasmGuardError> {
        let limits = wasmtime::StoreLimitsBuilder::new()
            .memory_size(0)
            .table_elements(0)
            .instances(1)
            .tables(0)
            .memories(0)
            .build();
        let mut store = wasmtime::Store::new(&self.engine, limits);
        store.limiter(|lim| lim);
        store
            .set_fuel(fuel_limit)
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;
        Ok(store)
    }

    /// Host-side checks that the Wasm module cannot express safely: its `i64.sub` wraps on
    /// overflow, so a wrapped `balance - spend` could masquerade as solvent.
    fn precheck_i64(balance: i64, spend: i64) -> Result<Option<WasmDecision>, WasmGuardError> {
        if spend < 0 {
            return Err(WasmGuardError::General(format!(
                "Negative spend rejected: illegal capital creation operation ({})",
                spend
            )));
        }
        // With spend >= 0, overflow means balance - spend < i64::MIN: below any floor.
        if balance.checked_sub(spend).is_none() {
            return Ok(Some(WasmDecision::SolvencyFloorBreached));
        }
        Ok(None)
    }

    fn decode_wasm_decision(res: i32) -> Result<WasmDecision, WasmGuardError> {
        match res {
            0 => Ok(WasmDecision::Permit),
            1 => Ok(WasmDecision::SolvencyFloorBreached),
            2 => Ok(WasmDecision::AdversarialSeparationViolation),
            other => Err(WasmGuardError::Trap(format!(
                "Unexpected WASM exit code {}",
                other
            ))),
        }
    }

    pub fn compile_universal_guard() -> Result<Self, WasmGuardError> {
        Self::compile_laws(0)
    }

    pub fn verify_pre_commit(
        &self,
        balance: i64,
        spend: i64,
        builder_driver_id: i32,
        auditor_driver_id: i32,
    ) -> Result<WasmDecision, WasmGuardError> {
        if let Some(decision) = Self::precheck_i64(balance, spend)? {
            return Ok(decision);
        }

        let mut store = self.new_sandboxed_store(DEFAULT_FUEL_LIMIT)?;
        let instance = wasmtime::Instance::new(&mut store, &self.module, &[])
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;
        let check_tx = instance
            .get_typed_func::<(i64, i64, i32, i32), i32>(&mut store, "check_tx")
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;

        let res = check_tx
            .call(
                &mut store,
                (balance, spend, builder_driver_id, auditor_driver_id),
            )
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;

        Self::decode_wasm_decision(res)
    }

    pub fn verify_floor_and_separation(
        &self,
        balance: i64,
        spend: i64,
        floor: i64,
        builder_driver_id: i32,
        auditor_driver_id: i32,
    ) -> Result<WasmDecision, WasmGuardError> {
        self.verify_floor_and_separation_with_fuel(
            balance,
            spend,
            floor,
            builder_driver_id,
            auditor_driver_id,
            DEFAULT_FUEL_LIMIT,
        )
    }

    pub fn verify_floor_and_separation_with_fuel(
        &self,
        balance: i64,
        spend: i64,
        floor: i64,
        builder_driver_id: i32,
        auditor_driver_id: i32,
        fuel_limit: u64,
    ) -> Result<WasmDecision, WasmGuardError> {
        if let Some(decision) = Self::precheck_i64(balance, spend)? {
            return Ok(decision);
        }

        let mut store = self.new_sandboxed_store(fuel_limit)?;
        let instance = wasmtime::Instance::new(&mut store, &self.module, &[])
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;
        let check_tx = instance
            .get_typed_func::<(i64, i64, i64, i32, i32), i32>(&mut store, "check_tx_floor")
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;

        let res = check_tx
            .call(
                &mut store,
                (balance, spend, floor, builder_driver_id, auditor_driver_id),
            )
            .map_err(|e| WasmGuardError::Trap(e.to_string()))?;

        Self::decode_wasm_decision(res)
    }

    pub fn verify_floor_and_separation_i128(
        &self,
        balance: i128,
        spend: i128,
        floor: i128,
        builder_driver_id: i32,
        auditor_driver_id: i32,
    ) -> Result<WasmDecision, WasmGuardError> {
        // 0. Spends must be non-negative. Negative spends violate linear accounting and REA conservation.
        if spend < 0 {
            return Err(WasmGuardError::General(format!(
                "Negative spend rejected: illegal capital creation operation ({})",
                spend
            )));
        }

        // 1. Separation of powers: builder and auditor driver identities must not collide
        if builder_driver_id != 0 && builder_driver_id == auditor_driver_id {
            return Ok(WasmDecision::AdversarialSeparationViolation);
        }

        // 2. If inputs fit safely within i64, execute in fuel-bounded WASM VM
        if balance >= i64::MIN as i128
            && balance <= i64::MAX as i128
            && spend <= i64::MAX as i128
            && floor >= i64::MIN as i128
            && floor <= i64::MAX as i128
        {
            return self.verify_floor_and_separation(
                balance as i64,
                spend as i64,
                floor as i64,
                builder_driver_id,
                auditor_driver_id,
            );
        }

        // 3. For ultra-scale ledgers exceeding i64::MAX ($9.22 quintillion),
        // perform exact 128-bit solvency checking without signed i64 overflow wraparound
        let remaining = balance.checked_sub(spend).ok_or_else(|| {
            WasmGuardError::Trap("Arithmetic underflow/overflow during spend calculation".to_string())
        })?;

        if remaining < floor {
            Ok(WasmDecision::SolvencyFloorBreached)
        } else {
            Ok(WasmDecision::Permit)
        }
    }
}
