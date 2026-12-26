-------------------------------- MODULE CTSPN --------------------------------
(* Canonical TLA+ Formal Specification for Colored Timed Stochastic Petri Nets *)
(* and Gödel Lock Conservation Invariants in AutoL (edsc)                      *)
EXTENDS Naturals, Integers, Sequences, FiniteSets, TLC

CONSTANTS 
    Places,          \* Finite set of Place IDs
    Transitions,     \* Finite set of Transition IDs
    Ledgers,         \* Subset of Places that represent financial balance accounts
    InitialMarking,  \* Function mapping Places -> Int (initial token counts or balance)
    Inflow,          \* Function mapping [Transitions, Places] -> Int (arc weights)
    Outflow          \* Function mapping [Transitions, Places] -> Int (arc weights)

VARIABLES 
    marking,         \* Current token distribution: Places -> Int
    clock,           \* Continuous / discrete logical clock
    stepCount        \* Total firing transitions executed

vars == <<marking, clock, stepCount>>

-----------------------------------------------------------------------------
(* Initial State Predicate *)
Init ==
    /\ marking = InitialMarking
    /\ clock = 0
    /\ stepCount = 0

(* Transition Enabled Predicate *)
Enabled(t) ==
    \A p \in Places : marking[p] >= Inflow[t, p]

(* Transition Firing Relation *)
Fire(t) ==
    /\ Enabled(t)
    /\ marking' = [p \in Places |-> marking[p] - Inflow[t, p] + Outflow[t, p]]
    /\ clock' = clock + 1
    /\ stepCount' = stepCount + 1

(* Next State Relation *)
Next ==
    \E t \in Transitions : Fire(t)

-----------------------------------------------------------------------------
(* THEOREM 1: Gödel Lock Conservation Law                                    *)
(* The net change across all internal financial ledgers must be zero for every *)
(* non-minting transition.                                                   *)
GodelLockConservation ==
    \A t \in Transitions :
        Enabled(t) =>
            (\sum p \in Ledgers : (Outflow[t, p] - Inflow[t, p])) = 0

(* THEOREM 2: Floor Non-Negativity Invariant                                  *)
(* Balances and resource places never violate their lower bounds.            *)
NonNegativeMarking ==
    \A p \in Places : marking[p] >= 0

(* THEOREM 3: Deadlock Freedom                                               *)
(* There always exists at least one enabled transition across state space.   *)
DeadlockFree ==
    \E t \in Transitions : Enabled(t)

(* Complete Specification *)
Spec == Init /\ [][Next]_vars

=============================================================================
