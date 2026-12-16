import Jlvm.Eval

/-
The theorems of the spike (formal/README.md states them in plain words).

Termination is not a theorem here but a property Lean's kernel checks: `eval` and its helpers are defined by
well-founded recursion, with no `partial` and no fuel, on (the size of the node, the elements a callback has left),
so every evaluation terminates. The theorems below bound what it does.
-/

namespace Jlvm

theorem initial_inv (limit : Nat) : Inv (initial limit) := ⟨Nat.zero_le _, Nat.le_refl _⟩

/-- The evaluation's soundness, read off the meter it ends with. -/
theorem evaluate_sound (root : Node) (data : Value) (env : List (String × Value)) (limit : Nat)
    (hl : limit < satMax) :
    let r := (eval root ⟨data, env, []⟩).run (initial limit)
    Inv r.meter ∧ r.meter.limit = limit ∧
      (∀ q a m', r = .fail (.outOfGas q a) m' → m'.used = m'.limit) :=
  let h := (eval root ⟨data, env, []⟩).sound (initial limit) (initial_inv limit) hl
  ⟨h.1, h.2.1, h.2.2.2⟩

/-- The largest gas limit lies below the saturation point, so a limit an evaluation accepts never saturates. -/
theorem maxGasLimit_lt_satMax : maxGasLimit < satMax := by decide

/-- **Theorem 1 (gas).** For any program, data, bindings and limit, the gas used never exceeds the limit, and an
evaluation that runs out of gas reports the whole limit as used (jlvm.md section 7, zk-jlvm.md section 2). A limit
over `2^53 - 1` is refused with no gas used, so no accepted limit reaches `2^63 - 1`, where gas saturates. -/
theorem gas_within_limit (root : Node) (data : Value) (env : List (String × Value)) (limit : Nat) :
    (evaluate root data env limit).gasUsed ≤ limit ∧
      (∀ q a, (evaluate root data env limit).result = .error (.outOfGas q a) →
        (evaluate root data env limit).gasUsed = limit) := by
  unfold evaluate
  split
  · rename_i hmax
    obtain ⟨hinv, hlim, hoog⟩ := evaluate_sound root data env limit (Nat.lt_of_le_of_lt hmax maxGasLimit_lt_satMax)
    split
    · rename_i v m h
      simp only [h, Res.meter] at hinv hlim
      exact ⟨hlim ▸ hinv.1, fun q a he => by cases he⟩
    · rename_i f m h
      simp only [h, Res.meter] at hinv hlim hoog
      refine ⟨hlim ▸ hinv.1, fun q a he => ?_⟩
      cases he
      exact hlim ▸ hoog q a m rfl
  · exact ⟨Nat.zero_le _, fun q a he => by cases he⟩

/-- **Theorem 2 (gas bounds paid work).** `steps` counts the node evaluations that paid their charge, each at least
10 gas (`chargeStep`), so there are at most `gasUsed / 10` of them, and so at most `limit / 10`, whatever the program
and its data. Every node pays before it evaluates any of its parts, except a computed path (`{"var": e}`), which pays
once `e` is evaluated (jlvm.md section 7). An evaluation that fails inside a computed path may therefore also have
entered, unpaid, the computed-path nodes around the failure: one chain of them, at most the program's nesting (256),
which is bounded before anything runs. That bound is not proved here (README). -/
theorem steps_bounded_by_gas (root : Node) (data : Value) (env : List (String × Value)) (limit : Nat) :
    10 * (evaluate root data env limit).steps ≤ (evaluate root data env limit).gasUsed ∧
      10 * (evaluate root data env limit).steps ≤ limit := by
  unfold evaluate
  split
  · rename_i hmax
    obtain ⟨hinv, hlim, _⟩ := evaluate_sound root data env limit (Nat.lt_of_le_of_lt hmax maxGasLimit_lt_satMax)
    split
    · rename_i v m h
      simp only [h, Res.meter] at hinv hlim
      exact ⟨hinv.2, hlim ▸ Nat.le_trans hinv.2 hinv.1⟩
    · rename_i f m h
      simp only [h, Res.meter] at hinv hlim
      exact ⟨hinv.2, hlim ▸ Nat.le_trans hinv.2 hinv.1⟩
  · exact ⟨Nat.le_refl _, Nat.zero_le _⟩

/-- The soundness of an evaluation of text, read off the meter it ends with. -/
theorem textEv_sound (program data : String) (env : List (String × Value)) (limit : Nat) (hl : limit < satMax) :
    let r := (textEv program data env).run (initial limit)
    Inv r.meter ∧ r.meter.limit = limit ∧
      (∀ q a m', r = .fail (.outOfGas q a) m' → m'.used = m'.limit) :=
  let h := (textEv program data env).sound (initial limit) (initial_inv limit) hl
  ⟨h.1, h.2.1, h.2.2.2⟩

/-- **Theorem 1 for an evaluation of text.** The inputs' and the result's charges are `charge`'s like every other, so
the gas an evaluation given its program and data as text uses never exceeds the limit either, and running out of gas
uses the whole limit (jlvm.md section 7, "The order of an evaluation"). -/
theorem gas_within_limit_text (program data : String) (env : List (String × Value)) (limit : Nat) :
    (evaluateText program data env limit).gasUsed ≤ limit ∧
      (∀ q a, (evaluateText program data env limit).result = .error (.outOfGas q a) →
        (evaluateText program data env limit).gasUsed = limit) := by
  unfold evaluateText
  split
  · rename_i hmax
    obtain ⟨hinv, hlim, hoog⟩ :=
      textEv_sound program data env limit (Nat.lt_of_le_of_lt hmax maxGasLimit_lt_satMax)
    split
    · rename_i v m h
      simp only [h, Res.meter] at hinv hlim
      exact ⟨hlim ▸ hinv.1, fun q a he => by cases he⟩
    · rename_i f m h
      simp only [h, Res.meter] at hinv hlim hoog
      refine ⟨hlim ▸ hinv.1, fun q a he => ?_⟩
      cases he
      exact hlim ▸ hoog q a m rfl
  · exact ⟨Nat.zero_le _, fun q a he => by cases he⟩

/-- **Theorem 3 (node count).** A value's node count is its weight with every payload term removed (`Value.nodes`,
`Value.payload`). Every value is at least one node and weighs at least its node count. Its weight is its node count
plus its payload units, added as weights add, saturating at `2^63 - 1`, and exactly that sum below the saturation
point. An array's or map's node count is the saturating sum, from 1, of its parts' counts, as its weight is. The
equality family's size charge and the result charge read the node count (`rates`, `textEv`). -/
theorem node_count :
    (∀ v : Value, 1 ≤ v.nodes) ∧
    (∀ v : Value, v.nodes ≤ v.weight) ∧
    (∀ v : Value, v.weight = min (v.nodes + v.payload) satMax) ∧
    (∀ v : Value, v.weight < satMax → v.weight = v.nodes + v.payload) ∧
    (∀ xs : List Value, (Value.arr xs).nodes = xs.foldl (fun n x => min (n + x.nodes) satMax) 1) ∧
    (∀ es : List (String × Value),
      (Value.map es).nodes = es.foldl (fun n e => min (n + (1 + e.2.nodes)) satMax) 1) :=
  ⟨Value.one_le_nodes, Value.nodes_le_weight, Value.weight_eq_sat_nodes_add_payload,
    Value.weight_eq_nodes_add_payload, Value.nodes_arr, Value.nodes_map⟩

/-- **Theorem 4 (a split charge is a lowering).** Charging `rn` per node and `rw` per unit of weight never exceeds
charging `rn + rw` per unit of weight, and never falls below `rw` per unit of weight. Schedule 3 splits the equality
family's 12 per unit of weight into 11 per node and 1 per unit of weight this way (`rates`), so no value pays more for
`==`, `!=`, `===` or `!==` than under schedule 2 (`eq_size_le`). -/
theorem mixed_le (rn rw : Nat) (v : Value) :
    rn * v.nodes + rw * v.weight ≤ (rn + rw) * v.weight ∧ rw * v.weight ≤ rn * v.nodes + rw * v.weight := by
  have := Value.nodes_le_weight v
  refine ⟨?_, Nat.le_add_left _ _⟩
  rw [Nat.add_mul]; exact Nat.add_le_add_right (Nat.mul_le_mul_left rn this) _

/-- The equality family's size charge on one argument, as `sized` takes it, is at most schedule 2's 12 per unit of
weight, saturation included. -/
theorem eq_size_le (v : Value) :
    (rates .eq).foldl (fun t (r, u) => gasAdd t (gasMul r (units u v))) 0 ≤ gasMul 12 v.weight := by
  have := Value.nodes_le_weight v
  simp only [rates, units, List.foldl, gasAdd, gasMul, satMax]
  omega

end Jlvm

-- No `sorry` and no axiom beyond Lean's standard ones (propext, Classical.choice, Quot.sound): CI checks this output.
#print axioms Jlvm.gas_within_limit
#print axioms Jlvm.steps_bounded_by_gas
#print axioms Jlvm.gas_within_limit_text
#print axioms Jlvm.node_count
#print axioms Jlvm.mixed_le
#print axioms Jlvm.eq_size_le
