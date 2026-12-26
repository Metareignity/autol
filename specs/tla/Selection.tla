---------------------------- MODULE Selection ----------------------------
(***************************************************************************)
(* Continuous selection in one niche (Evolution Charter laws 1-7), as      *)
(* implemented by edl_runtime::selection::step_weights / run_pass.         *)
(*                                                                         *)
(* Each variant holds a share of the niche's work (weights summing to     *)
(* Total). Every day each weight moves Rate% of the way to its target:    *)
(* a dominated variant's target is 0 and it is stopped once its share     *)
(* would fall below Stop; the others keep their ratio. Dominance may      *)
(* change between days (measurements move). The Rust test                 *)
(* `selection_model_check_tests.rs` checks these invariants exhaustively  *)
(* on bounded models against the production function.                     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Variants, Total, Rate, Stop

VARIABLES weight, dominated

Max(a, b) == IF a > b THEN a ELSE b
Sum(f) == LET RECURSIVE S(_) S(X) == IF X = {} THEN 0 ELSE
            LET x == CHOOSE y \in X : TRUE IN f[x] + S(X \ {x}) IN S(DOMAIN f)

Routable == {v \in Variants : weight[v] > 0}

Init ==
    /\ weight \in [Variants -> 0..Total]
    /\ Sum(weight) = Total
    /\ Routable # {}
    /\ dominated = [v \in Variants |-> FALSE]

(* Measurements move: any routable variant may become dominated, as long  *)
(* as some routable variant is not (dominance is a strict partial order). *)
Judge ==
    /\ dominated' \in [Variants -> BOOLEAN]
    /\ \A v \in Variants : dominated'[v] => weight[v] > 0
    /\ \E v \in Routable : ~dominated'[v]
    /\ UNCHANGED weight

Shrink(w) == w - Max((w * Rate) \div 100, 1)

(* One step: dominated variants shrink (stopped below Stop); the freed    *)
(* share goes to the others (abstracted: any redistribution that keeps    *)
(* the total and never lowers a non-dominated variant).                   *)
Step ==
    /\ \E w2 \in [Variants -> 0..Total] :
        /\ \A v \in Variants : dominated[v] =>
              w2[v] = IF Shrink(weight[v]) < Stop THEN 0 ELSE Shrink(weight[v])
        /\ \A v \in Variants : ~dominated[v] => w2[v] >= weight[v]
        /\ Sum(w2) = Total
        /\ weight' = w2
    /\ UNCHANGED dominated

Next == Judge \/ Step

Spec == Init /\ [][Next]_<<weight, dominated>>

(* Invariants *)
TotalConserved == Sum(weight) = Total
NicheNeverEmpty == Routable # {}
OnlyDominatedStop == [][\A v \in Variants : (weight[v] > 0 /\ weight'[v] = 0) => dominated[v]]_<<weight, dominated>>
NoJump == [][\A v \in Variants : dominated[v] => weight'[v] >= Shrink(weight[v]) \/ weight'[v] = 0]_<<weight, dominated>>
==========================================================================
