# MATHEMATICAL_AXIOMS.md — Formal Reference Invariants for EDSC

Do NOT import external XML/UML schemas. All external standards referenced in the architecture are distilled into the following 7 strict mathematical invariants that the Rust codebase must enforce:

## 1. ISO/IEC 15909 (Colored Timed Stochastic Petri Nets — CTSPN)
- **State Definition:** A marking $M$ is a vector over `Places` ($P_0 \dots P_n$).
  - For `PlaceKind::LinearLedger`, $M(p) \in \mathbb{Z}_{\ge \text{floor}}$ represents conserved fixed-point value.
  - For `PlaceKind::EntityQueue`, $M(p) \in \mathbb{N}_0$ represents count of tokens of `#Entity<State>`.
- **Enabling Rule:** A transition $t \in T$ is enabled at marking $M$ iff:
  $$\forall (p, w, \text{floor}) \in \text{InputArcs}(t): \quad M(p) \ge w \quad \land \quad M(p) - w \ge \text{floor}$$
- **Atomic Firing Semantics (Two-Phase Lock):**
  - At $t_{\text{start}}$: Immediately deduct $M(p) \leftarrow M(p) - w$ for all input arcs. Capital/tokens are now locked in-flight inside the `BinaryHeap` event.
  - At $t_{\text{complete}} = t_{\text{start}} + \Delta t$: Deposit $M(p') \leftarrow M(p') + w'$ along `output_on_ok` (if `passed == true`) or `output_on_err` (if `passed == false`).

## 2. Zeigler DEVS (Closure Under Coupling & Port Fusion)
- **No Runtime Hierarchy Overhead:** A `@holon` is strictly a compile-time namespace and port boundary.
- **Port Equivalence Axiom:** Given wire `@SourceHolon.out -> @TargetHolon.in`:
  - Static check (`E0501`): $\text{Type}(\text{SourceHolon.out}) \equiv \text{Type}(\text{TargetHolon.in})$.
  - Lowering rule: Both ports resolve to the **exact same `PlaceId(u32)`** in the flattened `CyberneticPetriNet` arena (`PORT::SourceHolon->TargetHolon::#Entity<State>`). Zero copying or intermediate transitions may be inserted between fused ports.

## 3. Daml / Move Linear Resource Type Theory + ISO/IEC 15944-4 (REA Duality)
- **Conservation of Stock:** No non-genesis transition may create or destroy `$ledger` units without an explicit `spend:` or `settle:` arc.
- **Interval Arithmetic Safety (`E0606`):** For any complementary settlement split of total $B$ parameterized by register $R \in [R_{\min}, R_{\max}]$:
  $$\text{Leg}_1 = R, \quad \text{Leg}_2 = B - R$$
  - Notice $\text{Leg}_1 + \text{Leg}_2 = B$ is algebraically invariant for all $R$.
  - To prevent negative transfers (`Leg_2 < 0`), the compiler must statically prove at compile time that $B \ge R_{\max}$.

## 4. Bayesian Conjugate Updating & Welford Online Moments
- **Pass Rate (`Beta(α, β)`):**
  - Prior: $\alpha_0, \beta_0 > 0$.
  - On single live observation $y \in \{\text{true}, \text{false}\}$:
    $$\alpha_{t+1} = \alpha_t + \mathbb{I}(y = \text{true}), \quad \beta_{t+1} = \beta_t + \mathbb{I}(y = \text{false})$$
  - Posterior mean pass probability: $\hat{p} = \frac{\alpha}{\alpha + \beta}$.
- **Latency (`LogNormal(μ, σ)` in log-space $x = \ln(\max(1, \Delta t))$):**
  - Update count $n \leftarrow n + 1$.
  - $\delta = x - \mu_{\ln}$, $\quad \mu_{\ln} \leftarrow \mu_{\ln} + \frac{\delta}{n}$.
  - $\delta_2 = x - \mu_{\ln}$, $\quad M_2 \leftarrow M_2 + \delta \cdot \delta_2$.
  - Sample variance in log-space: $s^2_{\ln} = \frac{M_2}{n - 1}$.

## 5. Discrete-Time Cybernetic Control Laws (`^controller`)
- **Clamped PID Controller:**
  - Error: $e_k = \text{Setpoint} - M(\text{LedgerPlace})$.
  - Anti-windup Integral: $I_k = \text{clamp}(I_{k-1} + e_k, -10000.0, 10000.0)$.
  - Derivative: $D_k = e_k - e_{k-1}$.
  - Output update: $R_{k+1} = \text{clamp}\left(R_k + \text{round}(K_p e_k + K_i I_k + K_d D_k), R_{\min}, R_{\max}\right)$.
- **Fractional Kelly Allocator:**
  - Given empirical pass rate $\hat{p} \in [0, 1]$ and Kelly fraction $f \in (0, 1]$:
  - Edge $E = \max(0.0, 2\hat{p} - 1)$.
  - Output update: $R_{k+1} = \text{clamp}\left(\text{round}(R_{\text{init}} \cdot (1.0 + f \cdot E)), R_{\min}, R_{\max}\right)$.

## 6. W3C PROV-DM Hash-Chained Provenance & Merkle Checkpoints
- Every state transition logs a tuple:
  $$H_k = \text{SHA256}(\text{seq}_k \parallel t_k \parallel \text{TransitionID} \parallel \text{ActorDriver} \parallel \text{EntityStateOut} \parallel \Delta \text{Ledger} \parallel \text{OutcomeOK} \parallel H_{k-1})$$
- **Hot-Swap Conservation Proof:** When migrating live state from `PetriNet_v1` to `PetriNet_v2`, let $L$ be the set of all `LinearLedger` places:
  $$\sum_{p \in L_{v1}} M_{v1}(p) == \sum_{p \in L_{v2}} M_{v2}(p)$$
  If false, abort hot-swap immediately.

## 7. Real Crate APIs to Respect (Anti-Hallucination Cheat Sheet)
- **`pest 2.7`:** Put `#[derive(Parser)] #[grammar = "edl.pest"] pub struct EdlParser;` in `crates/edl-parser/src/lib.rs`, and place `edl.pest` directly inside `crates/edl-parser/src/edl.pest`.
- **`ed25519-dalek 2.1`:** Use `SigningKey::generate(&mut csprng)`, `Signer::sign(&signing_key, msg)`, `VerifyingKey::verify(&verifying_key, msg, &signature)`. Do NOT use deprecated v1 `Keypair` structs.
- **`wasmtime`:** Use `Config::new().consume_fuel(true)`, `Store::set_fuel(10_000)`, and `Instance::get_typed_func::<(i64, i64, i32, i32), i32>(&mut store, "check_tx")`.c