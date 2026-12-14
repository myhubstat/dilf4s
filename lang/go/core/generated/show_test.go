package generated_test

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/scasplte2/dilf4s/lang/go/core"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/jlvm"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/sigmavectors"
)

// The verbs a caller formats a model with: each but %#v and %v reaches no Stringer, so fmt would walk the struct.
var verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"}

// A recursive model a caller builds 200,000 levels deep formats on a 16 MiB stack, through every verb, alone, in an
// Optional, a TextMap, a slice or a record of another rule: each record of its cycle shows core.DebugDepth levels and
// then "…", recursing no deeper, as Rust's Debug and a Value's String do (GAP-47).
func TestARecursiveModelFormatsWithinItsDepthOnASmallStack(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(16 << 20))
	const deep = 200_000
	var applied, arrayed, pointed, mapped, pathed, spread jlvm.JlvmExpr = jlvm.JlvmNull{}, jlvm.JlvmNull{}, jlvm.JlvmNull{}, jlvm.JlvmNull{}, jlvm.JlvmNull{}, jlvm.JlvmNull{}
	sigma := sigmavectors.SigmaProposition{Type: sigmavectors.SigmaTypeDlog}
	for range deep {
		applied = jlvm.JlvmApply{Op: jlvm.JlvmOpAdd, Args: []jlvm.JlvmExpr{applied}}
		arrayed = jlvm.JlvmArray{Arr: []jlvm.JlvmExpr{arrayed}}
		// a pointer to a record is no alternative, but a choice can hold one
		pointed = &jlvm.JlvmArray{Arr: []jlvm.JlvmExpr{pointed}}
		mapped = jlvm.JlvmMap{Map: core.TextMapFrom(map[string]jlvm.JlvmExpr{"k": mapped})}
		pathed = jlvm.JlvmVarAt{Path: pathed}
		spread = jlvm.JlvmSpread{Spread: jlvm.JlvmOpAdd, Arg: spread}
		sigma = sigmavectors.SigmaProposition{Type: sigmavectors.SigmaTypeAnd, Children: core.Some([]sigmavectors.SigmaProposition{sigma})}
	}
	cases := []struct {
		name   string
		x      any
		record string
	}{
		{"an application", applied, "JlvmApply{"},
		{"an array", arrayed, "JlvmArray{"},
		{"pointers a choice holds", pointed, "JlvmArray{"},
		{"a map", mapped, "JlvmMap{"},
		{"a computed path", pathed, "JlvmVarAt{"},
		{"a spread", spread, "JlvmSpread{"},
		{"a proposition", sigma, "SigmaProposition{"},
		{"an Optional of propositions", sigma.Children, "SigmaProposition{"},
		{"a TextMap of expressions", mapped.(jlvm.JlvmMap).Map, "JlvmMap{"},
		{"a slice of expressions", []jlvm.JlvmExpr{applied, arrayed}, "JlvmApply{"},
		{"a record of another rule", jlvm.JlvmProgram{Expr: applied}, "JlvmApply{"},
	}
	for _, c := range cases {
		for _, verb := range verbs {
			out := fmt.Sprintf(verb, c.x)
			if verb == "%x" {
				continue // hex of the text: its length is all there is to check
			}
			if got := strings.Count(out, c.record); got != core.DebugDepth {
				t.Errorf("%s under %s shows %d levels of %s, want %d", c.name, verb, got, c.record, core.DebugDepth)
			}
			if !strings.Contains(out, "…") {
				t.Errorf("%s under %s elides nothing", c.name, verb)
			}
		}
		if hex := fmt.Sprintf("%x", c.x); len(hex) > 4*(core.DebugBudget+len("…")) {
			t.Errorf("%s under %%x is %d bytes", c.name, len(hex))
		}
	}
	if got, want := sigma.Children.String(), fmt.Sprint(sigma.Children); got != want {
		t.Errorf("Optional's String is not its %%v: %q, %q", got, want)
	}
	if got, want := applied.(jlvm.JlvmApply).String(), fmt.Sprint(applied); got != want {
		t.Errorf("a record's String is not its %%v: %q, %q", got, want)
	}
}

// Within the depth, a recursive model shows each level whole, its other fields as fmt formats them; one level more is
// "…" in place of the record past the depth.
func TestARecursiveModelShowsEachLevelWithinItsDepth(t *testing.T) {
	var at, past jlvm.JlvmExpr = jlvm.JlvmNull{}, jlvm.JlvmNull{}
	for range core.DebugDepth {
		at = jlvm.JlvmArray{Arr: []jlvm.JlvmExpr{at}}
	}
	past = jlvm.JlvmArray{Arr: []jlvm.JlvmExpr{at}}
	levels := strings.Repeat("JlvmArray{Arr: [", core.DebugDepth)
	closes := strings.Repeat("]}", core.DebugDepth)
	if got, want := fmt.Sprint(at), levels+"{}"+closes; got != want {
		t.Errorf("%d levels: %s, want %s", core.DebugDepth, got, want)
	}
	if got, want := fmt.Sprint(past), levels+"…"+closes; got != want {
		t.Errorf("%d levels: %s, want %s", core.DebugDepth+1, got, want)
	}
	one := core.Int64(1)
	x := jlvm.JlvmApply{Op: jlvm.JlvmOpAdd, Args: []jlvm.JlvmExpr{jlvm.JlvmLit{Lit: one}, jlvm.JlvmVarAt{Path: jlvm.JlvmNull{}}}}
	if got, want := fmt.Sprint(x), "JlvmApply{Op: +, Args: [{1}, JlvmVarAt{Path: {}, Default: none}]}"; got != want {
		t.Errorf("an application: %s, want %s", got, want)
	}
	if got, want := fmt.Sprintf("%q", x), fmt.Sprintf("%q", fmt.Sprint(x)); got != want {
		t.Errorf("%%q quotes the text: %s, want %s", got, want)
	}
	m := jlvm.JlvmMap{Map: core.TextMapFrom(map[string]jlvm.JlvmExpr{"b": jlvm.JlvmNull{}, "a": x})}
	if got, want := fmt.Sprint(m), `JlvmMap{Map: {"a": `+fmt.Sprint(x)+`, "b": {}}}`; got != want {
		t.Errorf("a map: %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(m.Map), `{"a": `+fmt.Sprint(x)+`, "b": {}}`; got != want {
		t.Errorf("a TextMap: %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(core.None[jlvm.JlvmExpr]()), "none"; got != want {
		t.Errorf("an absent Optional: %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(core.Some[jlvm.JlvmExpr](x)), fmt.Sprint(x); got != want {
		t.Errorf("a present Optional: %s, want %s", got, want)
	}
}

// A pointer to a record a choice holds, which no alternative is, is shown as what it points to, and a nil one as
// "nil", never followed, by fmt and by the String of the record holding it.
func TestAPointerAChoiceHoldsIsShownAndANilOneIsNotFollowed(t *testing.T) {
	var none *jlvm.JlvmArray
	x := jlvm.JlvmArray{Arr: []jlvm.JlvmExpr{none, &jlvm.JlvmApply{Op: jlvm.JlvmOpAdd}, &jlvm.JlvmNull{}}}
	want := "JlvmArray{Arr: [nil, &JlvmApply{Op: +, Args: []}, &{}]}"
	if got := x.String(); got != want {
		t.Errorf("String: %s, want %s", got, want)
	}
	if got := fmt.Sprint(x); got != want {
		t.Errorf("fmt: %s, want %s", got, want)
	}
	// a choice of texts, whose ShowAt a pointer's method set holds too
	op := jlvm.JlvmOpAdd
	for _, c := range []struct {
		name string
		x    core.Optional[*jlvm.JlvmOp]
		want string
	}{{"a nil text", core.Some((*jlvm.JlvmOp)(nil)), "nil"}, {"a text", core.Some(&op), "&+"}} {
		if got := c.x.String(); got != c.want {
			t.Errorf("%s: String: %s, want %s", c.name, got, c.want)
		}
		if got := fmt.Sprint(c.x); got != c.want {
			t.Errorf("%s: fmt: %s, want %s", c.name, got, c.want)
		}
	}
}

// A leaf a record holds is read only as far as the budget shows it: text, and a choice of texts, which a caller may
// build of any length.
func TestALongLeafIsReadOnlyAsFarAsTheBudget(t *testing.T) {
	long := strings.Repeat("ab", 8<<20)
	cases := []struct {
		name string
		x    any
		head string
	}{
		{"text", sigmavectors.SigmaProposition{Type: sigmavectors.SigmaTypeDlog, Pk: core.Some("0x" + long)}, "SigmaProposition{Type: dlog, Pk: 0xabab"},
		{"a choice of texts", sigmavectors.SigmaProposition{Type: sigmavectors.SigmaType(long)}, "SigmaProposition{Type: abab"},
		{"an operator", jlvm.JlvmApply{Op: jlvm.JlvmOp(long)}, "JlvmApply{Op: abab"},
	}
	for _, c := range cases {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		out := fmt.Sprint(c.x)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Errorf("%s: %d bytes allocated", c.name, allocated)
		}
		if len(out) != core.DebugBudget+len("…") || !strings.HasPrefix(out, c.head) {
			t.Errorf("%s: %d bytes, %q", c.name, len(out), out[:min(len(out), 48)])
		}
	}
}

// A model shares its parts, so one doubled at each of 60 levels stands for 2^60 records: its rendering stops at
// core.DebugBudget bytes, then "…", as a Value's does.
func TestASharedRecursiveModelFormatsWithinItsBudget(t *testing.T) {
	var doubled jlvm.JlvmExpr = jlvm.JlvmNull{}
	sigma := sigmavectors.SigmaProposition{Type: sigmavectors.SigmaTypeDlog}
	for range 60 {
		doubled = jlvm.JlvmArray{Arr: []jlvm.JlvmExpr{doubled, doubled}}
		sigma = sigmavectors.SigmaProposition{Type: sigmavectors.SigmaTypeOr, Children: core.Some([]sigmavectors.SigmaProposition{sigma, sigma})}
	}
	for name, x := range map[string]any{"an array": doubled, "a proposition": sigma} {
		out := fmt.Sprint(x)
		if len(out) != core.DebugBudget+len("…") || !strings.HasSuffix(out, "…") {
			t.Errorf("%s: %d bytes, ending %q", name, len(out), out[max(0, len(out)-8):])
		}
	}
}
