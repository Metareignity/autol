# Metareignity Evolution Charter

**Tier 3 (constitutional). Founder signature required.** This charter defines how the enterprise changes itself: what may compete, how a winner is decided, how losers retire, how it grows, and what may never change. Every rule here is enforced by the kernel, the checker or the supervisor; none is enforced by prompts.

## 1. Primitives

| Term | Definition |
|---|---|
| **Niche** | A job the enterprise must do, with a declared **fitness vector**: hard constraints (must hold) and objectives (more or less is better). |
| **Variant** | One way of doing a niche's job: a workflow, an actor mix (AI, human or both), a price point, or a code path. Every variant has a lineage ID. |
| **Fitness** | A vector computed only from the vitals ledger: outcomes, latency, cost, revenue, retention, risk. Never an opinion. |
| **Mutation** | A typed change that produces a new variant, checked by the compiler and the prover before it may exist. |
| **Lifecycle** | `born → challenger → incumbent → deprecated → draining → retired`. |
| **Holon** | A sub-enterprise with its own ledgers; the unit whose solvency is measured. |

## 2. Laws

1. **Incumbent protection.** An incumbent runs unchanged until a challenger dominates it on its niche's fitness vector over the evaluation window, with a statistical margin. No actor (AI, human or founder) may deprecate a working variant by opinion. Demotion is continuous: a dominated variant's share shrinks by a bounded step per evaluation and the variant is stopped once its share falls below a stop threshold. A stopped variant may re-enter at the exploration share once its evidence has expired, and must prove itself again.
2. **Pareto diversity.** A variant is anything that receives a niche's work (an actor seat, a workflow, a department) and is judged end to end over what only it does. Every non-dominated variant may live. Work is routed to the variant that best fits each segment's declared preferences; price tiers are points on the front.
3. **Survival by solvency.** A variant lives while its own P&L is non-negative over a rolling window, at any size. Sustained negative margin starts deprecation.
4. **Size by return.** Capital, traffic and workers are allocated in proportion to measured return.
5. **Bounded exploration.** Challengers receive a capped share of real work and budget (the mutation rate). Most work goes to proven variants.
6. **Runway.** A newborn variant receives a capped budget and a deadline to reach solvency; missing it retires the variant.
7. **Carrying capacity.** Each niche holds only what its resources fund. When capacity binds, the weakest by return on resources is squeezed first.
8. **No silent death.** Deprecation stops new intake, drains or migrates in-flight work, then retires. A design change may not drop live work unless an explicit migration is declared.
9. **Speciation.** A saturated, solvent niche may spawn adjacent niches or holons, within capacity.
10. **Erase cycle.** Retired variants, stale state and waste are consolidated into history and erased on a schedule. Every erasure is journaled.
11. **Actor agnosticism.** No role is bound to an actor kind. Separation of duties requires independence (different actor, department and driver), never "must be human" or "must be AI". Seats are held by whichever measures better and change hands as measurements change.

## 3. Germline (never mutated except by Tier 3 ratification)

- This charter and the System Design Charter.
- Ledgers, capital conservation and floors.
- The WORM audit journal and signed decisions.
- The scoring and selection code (vitals, sustainability, trials, selection): the enterprise may not change its own yardstick.
- The autonomy machinery (tier classifier, merge actor, limits, kill switch).

## 4. Honest measurement

- Simulated revenue never counts toward fitness or solvency.
- Costs on the ledger are real: AI capacity, human time, infrastructure.
- Promotion and deprecation decisions require a sequential statistical test with stated error bounds; single runs never decide.

## 5. Enforcement map

| Law | Enforced by |
|---|---|
| 1, 2, 5 | Selection runtime (champion/challenger, Pareto front), deterministic work splitting |
| 3, 4, 6, 7 | Holon P&L, solvency test, allocation controllers, capacity limits |
| 8 | Kernel lifecycle states; hot-swap refuses to drop non-empty places without `migrate:` |
| 9 | Designer speciation operators, checked by the prover |
| 10 | Supervisor erase cycle with journaled kernel methods |
| 11 | Checker: separation rules compare independence, never actor kind |
| §3 | Tier classifier: germline paths and constructs are Tier 3 |

## 6. Ratification

Ratified when the founder merges this document. Amendments follow Tier 3.
