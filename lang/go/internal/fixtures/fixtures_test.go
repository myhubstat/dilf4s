package fixtures_test

import (
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/scasplte2/dilf4s/lang/go/core"
	"github.com/scasplte2/dilf4s/lang/go/internal/fixtures/fixturea"
	"github.com/scasplte2/dilf4s/lang/go/internal/fixtures/fixtureb"
	"github.com/scasplte2/dilf4s/lang/go/internal/fixtures/fixturec"
)

// modelCodec is a generated model by its rule, as a decode-then-encode round trip of a canonical value.
type modelCodec struct {
	rule      string
	roundTrip func(core.Value) (core.Value, error)
}

func model[T any](rule string, dec func(core.Value) (T, error), enc func(T, core.Encoding) (core.Value, error)) modelCodec {
	return modelCodec{rule: rule, roundTrip: func(v core.Value) (core.Value, error) {
		x, err := dec(v)
		if err != nil {
			return core.Value{}, err
		}
		return enc(x, core.Encoding{})
	}}
}

// roundTrip encodes x, decodes the value, and encodes the result again: both values must be equal.
func roundTrip[T any](t *testing.T, x T, enc func(T, core.Encoding) (core.Value, error), dec func(core.Value) (T, error)) T {
	t.Helper()
	v, err := enc(x, core.Encoding{})
	if err != nil {
		t.Fatalf("encodes: %v", err)
	}
	back, err := dec(v)
	if err != nil {
		t.Fatalf("decodes: %v", err)
	}
	again, err := enc(back, core.Encoding{})
	if err != nil || !again.Equal(v) {
		t.Fatalf("encodes back as %v, %v", again, err)
	}
	return back
}

func big128() core.Int {
	n, _ := new(big.Int).SetString("340282366920938463463374607431768211455", 10)
	i, _ := core.IntFromBig(n)
	return i
}

// Every construct of the profile round-trips through the generated model.
func TestEverythingRoundTrips(t *testing.T) {
	m, err := core.NewTextMap(core.TextEntry[fixturea.Items]{Key: "k", Value: fixturea.Items{{X: 1}, {X: 2}}}, core.TextEntry[fixturea.Items]{Key: "a", Value: nil})
	if err != nil {
		t.Fatal(err)
	}
	any, _ := core.Text("anything")
	x := fixtureb.Everything{
		U: 1<<64 - 1, I: core.IntOf(-1 << 62), N: core.IntOf(-7), U32: 255, I32: -5, U64: 1<<64 - 1, I64: -1 << 63, Big: big128(),
		Bytes: []byte{1, 2}, Fixed: [4]byte{9, 8, 7, 6}, Sized: []byte{1}, BoundedByLimit: make([]byte, 1024),
		Text: "é", SizedText: "12345678", Hex: "00ff", Hex0x: "0x", Decimal: "0", StateKey: "a/b.c_d-e",
		Flag: true, Any: any, List: [][]uint64{{}, {1, 2}}, Bounded: []string{"x"}, Map: m,
		Maybe: core.Some(fixtureb.WideLow), Choice: core.Some[fixtureb.Choice](fixtureb.ChoiceMode{Value: fixturea.ModeOff}),
		Mode: fixturea.ModeOn, Op: fixtureb.OpEq, Items: fixturea.Items{{X: 3}},
	}
	back := roundTrip(t, x, fixtureb.EncodeEverything, fixtureb.DecodeEverything)
	if back.Fixed != x.Fixed || back.Big.Cmp(x.Big) != 0 || back.Map.Len() != 2 || back.Op != fixtureb.OpEq {
		t.Fatalf("decoded as %+v", back)
	}
	v, _ := fixtureb.EncodeEverything(x, core.Encoding{})
	if version, _ := v.Get("version"); !version.Equal(core.Int64(1)) {
		t.Fatal("the literal field is written")
	}
	// each bound refuses one past it, as its decoder would
	for name, bad := range map[string]fixtureb.Everything{
		"a uint32 past 255":      with(x, func(e *fixtureb.Everything) { e.U32 = 256 }),
		"an int32 past 5":        with(x, func(e *fixtureb.Everything) { e.I32 = 6 }),
		"a sized byte string":    with(x, func(e *fixtureb.Everything) { e.Sized = nil }),
		"bytes past the limit":   with(x, func(e *fixtureb.Everything) { e.BoundedByLimit = make([]byte, 1025) }),
		"sized text":             with(x, func(e *fixtureb.Everything) { e.SizedText = "123456789" }),
		"hex":                    with(x, func(e *fixtureb.Everything) { e.Hex = "0F" }),
		"0x hex":                 with(x, func(e *fixtureb.Everything) { e.Hex0x = "00" }),
		"a decimal":              with(x, func(e *fixtureb.Everything) { e.Decimal = "01" }),
		"a state key":            with(x, func(e *fixtureb.Everything) { e.StateKey = "a//b" }),
		"too many":               with(x, func(e *fixtureb.Everything) { e.Bounded = []string{"a", "b", "c", "d"} }),
		"too few":                with(x, func(e *fixtureb.Everything) { e.Bounded = nil }),
		"a nint":                 with(x, func(e *fixtureb.Everything) { e.N = core.IntOf(0) }),
		"a mode that is not one": with(x, func(e *fixtureb.Everything) { e.Mode = "sideways" }),
		"the zero enumeration":   with(x, func(e *fixtureb.Everything) { e.Maybe = core.Some(fixtureb.Wide(0)) }),
		"a nil choice":           with(x, func(e *fixtureb.Everything) { e.Choice = core.Some[fixtureb.Choice](nil) }),
		"text that is not UTF-8": with(x, func(e *fixtureb.Everything) { e.Text = "\xff" }),
	} {
		if _, err := fixtureb.EncodeEverything(bad, core.Encoding{}); err == nil {
			t.Errorf("%s encoded", name)
		}
	}
}

func with(x fixtureb.Everything, change func(*fixtureb.Everything)) fixtureb.Everything {
	change(&x)
	return x
}

// A choice is told apart by Go type when encoding, and by keys or text when decoding; another package's record and
// choice of texts are wrapped.
func TestChoiceAlternatives(t *testing.T) {
	for _, c := range []fixtureb.Choice{
		fixtureb.ChoiceItem{Value: fixturea.Item{X: 5}},
		fixtureb.Local{Y: 6},
		fixtureb.ChoiceEmpty{},
		fixtureb.ChoiceMode{Value: fixturea.ModeOn},
	} {
		if back := roundTrip(t, c, fixtureb.EncodeChoice, fixtureb.DecodeChoice); back != c {
			t.Errorf("%#v decodes as %#v", c, back)
		}
	}
	if _, err := fixtureb.EncodeChoice(fixtureb.ChoiceMode{Value: "sideways"}, core.Encoding{}); err == nil {
		t.Error("a wrapped mode that is not one encoded")
	}
}

// A record holding itself by value holds a pointer: a chain encodes, and one nested past the depth limit is a typed
// error, not a stack overflow.
func TestARecordHoldingItselfIsHeldThroughAPointer(t *testing.T) {
	leaf := fixtureb.Node{Value: 1}
	n := fixtureb.Node{Value: 2, Next: core.Some(&leaf), Children: []fixtureb.Node{leaf}}
	back := roundTrip(t, n, fixtureb.EncodeNode, fixtureb.DecodeNode)
	next, _ := back.Next.Get()
	if next == nil || next.Value != 1 || next == &leaf {
		t.Fatal("the decoded chain is a fresh copy")
	}
	deep := fixtureb.Node{}
	for range 10_000 {
		prev := deep
		deep = fixtureb.Node{Next: core.Some(&prev)}
	}
	var de core.CanonicalErrorDepthExceeded
	if _, err := fixtureb.EncodeNode(deep, core.Encoding{}); !errors.As(err, &de) {
		t.Fatalf("a deep chain: %v", err)
	}
	if _, err := fixtureb.EncodePong(fixtureb.Pong{}, core.Encoding{}); err == nil {
		t.Fatal("a nil required pointer encoded")
	}
	p := roundTrip(t, fixtureb.Pong{Ping: &fixtureb.Ping{}}, fixtureb.EncodePong, fixtureb.DecodePong)
	if p.Ping == nil {
		t.Fatal("a mutual record decodes")
	}
}

// A model can hold one value in two fields, so a tree of 60 levels stands for 2^60 leaves: encoding charges each node
// it builds against the budget, and refuses it as TooLarge once the budget is built, never expanding it.
func TestAForkedModelIsBoundedByTheBudget(t *testing.T) {
	var b fixtureb.Branch = fixtureb.Leaf{Leaf: 1}
	for range 60 {
		b = fixtureb.Tree{Left: b, Right: b}
	}
	var tooLarge core.TooLarge
	if _, err := fixtureb.EncodeBranch(b, core.EncodingWithin(10_000)); !errors.As(err, &tooLarge) || tooLarge.Limit != 10_000 {
		t.Fatalf("within 10,000: %v", err)
	}
	small := fixtureb.Tree{Left: fixtureb.Leaf{Leaf: 1}, Right: fixtureb.Leaf{Leaf: 2}}
	if back := roundTrip(t, fixtureb.Branch(small), fixtureb.EncodeBranch, fixtureb.DecodeBranch); back != fixtureb.Branch(small) {
		t.Fatalf("a small tree decodes as %#v", back)
	}
}

// Each record of a recursive model's cycle formats itself within core.DebugDepth levels, wherever it holds itself (by
// pointer, optionally, in a slice, through a choice or through another record), so one a caller builds 200,000 levels
// deep formats on a 16 MiB stack, under every verb; a model sharing a part at each level stops at core.DebugBudget
// bytes (GAP-47).
func TestARecursiveModelFormatsWithinABound(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(16 << 20))
	leaf := fixtureb.Node{Value: 1}
	n := fixtureb.Node{Value: 2, Next: core.Some(&leaf), Children: []fixtureb.Node{leaf}}
	shown := "Node{Value: 2, Next: &Node{Value: 1, Next: none, Children: []}, Children: [Node{Value: 1, Next: none, Children: []}]}"
	if got := fmt.Sprint(n); got != shown {
		t.Errorf("a node: %s, want %s", got, shown)
	}
	if got, want := fmt.Sprint(fixtureb.Pong{}), "Pong{Ping: nil}"; got != want {
		t.Errorf("a nil pointer: %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(fixtureb.Tree{Left: (*fixtureb.Tree)(nil), Right: &fixtureb.Leaf{Leaf: 2}}), "Tree{Left: nil, Right: &{2}}"; got != want {
		t.Errorf("pointers a choice holds: %s, want %s", got, want)
	}
	c := fixturec.Chain{
		Items:  fixtureb.ItemsAgain{{X: 1}},
		Next:   core.Some(&fixturec.Chain{Choice: core.Some[fixtureb.Choice](fixtureb.ChoiceItem{Value: fixturea.Item{X: 3}})}),
		Choice: core.Some[fixtureb.Choice](fixtureb.ChoiceMode{Value: fixturea.ModeOn}),
	}
	shownChain := "Chain{Items: [{1}], Next: &Chain{Items: [], Next: none, Choice: {{3}}}, Choice: {on}}"
	if got := fmt.Sprint(c); got != shownChain {
		t.Errorf("another package's alias and choice: %s, want %s", got, shownChain)
	}
	if got, want := fmt.Sprint(fixtureb.ChoiceMode{Value: fixturea.ModeOn}), "{on}"; got != want {
		t.Errorf("a wrapper as fmt formats it: %s, want %s", got, want)
	}
	// a pointer to a wrapper, which a choice may hold though no alternative, and a nil one, never followed
	for _, w := range []struct {
		held fixtureb.Choice
		want string
	}{
		{(*fixtureb.ChoiceMode)(nil), "Chain{Items: [], Next: none, Choice: nil}"},
		{&fixtureb.ChoiceMode{Value: fixturea.ModeOn}, "Chain{Items: [], Next: none, Choice: &{on}}"},
	} {
		held := fixturec.Chain{Choice: core.Some(w.held)}
		if got := held.String(); got != w.want {
			t.Errorf("a pointer to a wrapper: String: %s, want %s", got, w.want)
		}
		if got := fmt.Sprint(held); got != w.want {
			t.Errorf("a pointer to a wrapper: fmt: %s, want %s", got, w.want)
		}
	}
	const deep = 200_000
	next, children, ping, chain := fixtureb.Node{}, fixtureb.Node{}, fixtureb.Ping{}, fixturec.Chain{}
	var branch, pointed fixtureb.Branch = fixtureb.Leaf{Leaf: 1}, fixtureb.Leaf{Leaf: 1}
	for range deep {
		prev := next
		next = fixtureb.Node{Next: core.Some(&prev)}
		children = fixtureb.Node{Children: []fixtureb.Node{children}}
		inner := ping
		ping = fixtureb.Ping{Pong: core.Some(&fixtureb.Pong{Ping: &inner})}
		branch = fixtureb.Tree{Left: branch, Right: fixtureb.Leaf{Leaf: 2}}
		pointed = &fixtureb.Tree{Left: pointed, Right: fixtureb.Leaf{Leaf: 2}}
		before := chain
		chain = fixturec.Chain{Items: fixtureb.ItemsAgain{{X: 1}}, Next: core.Some(&before)}
	}
	// a caller's pointers can close a cycle, which has no depth at all
	cycle := fixtureb.Node{Value: 3}
	cycle.Next = core.Some(&cycle)
	cases := []struct {
		name   string
		x      any
		record string
		levels int
	}{
		{"through an optional pointer", next, "Node{", core.DebugDepth},
		{"around a cycle of pointers", cycle, "Node{", core.DebugDepth},
		{"through a slice", children, "Node{", core.DebugDepth},
		// a Ping and a Pong at each level of the cycle, each a record
		{"through another record", ping, "Ping{", core.DebugDepth / 2},
		{"through a choice", branch, "Tree{", core.DebugDepth},
		{"through pointers a choice holds", pointed, "Tree{", core.DebugDepth},
		{"beside another package's alias", chain, "Chain{", core.DebugDepth},
	}
	for _, c := range cases {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d"} {
			out := fmt.Sprintf(verb, c.x)
			if got := strings.Count(out, c.record); got != c.levels || !strings.Contains(out, "…") {
				t.Errorf("%s under %s shows %d levels of %s (want %d), eliding: %v", c.name, verb, got, c.record, c.levels, strings.Contains(out, "…"))
			}
		}
	}
	var forked fixtureb.Branch = fixtureb.Leaf{Leaf: 1}
	for range 60 {
		forked = fixtureb.Tree{Left: forked, Right: forked}
	}
	if out := fmt.Sprint(forked); len(out) != core.DebugBudget+len("…") || !strings.HasSuffix(out, "…") {
		t.Errorf("a forked tree: %d bytes", len(out))
	}
}

// A choice of texts, held directly or wrapped as another package's choice's alternative, is read only as far as the
// budget shows it: a caller may build one of any length.
func TestALongTextChoiceIsReadOnlyAsFarAsTheBudget(t *testing.T) {
	long := fixturea.Mode(strings.Repeat("o", 16<<20))
	wrapped := fixturec.Chain{Choice: core.Some[fixtureb.Choice](fixtureb.ChoiceMode{Value: long})}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out := fmt.Sprint(wrapped)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Errorf("%d bytes allocated", allocated)
	}
	if len(out) != core.DebugBudget+len("…") || !strings.HasPrefix(out, "Chain{Items: [], Next: none, Choice: {ooo") {
		t.Errorf("%d bytes, %q", len(out), out[:min(len(out), 48)])
	}
}

// An enumeration's cases are numbered from 1 and written as their integers, however wide.
func TestAWideEnumeration(t *testing.T) {
	low, _ := new(big.Int).SetString("-18446744073709551616", 10)
	for _, c := range []struct {
		w    fixtureb.Wide
		wire *big.Int
	}{{fixtureb.WideLow, low}, {fixtureb.WideHigh, new(big.Int).SetUint64(1<<64 - 1)}, {fixtureb.WideSmall, big.NewInt(3)}} {
		v, err := fixtureb.EncodeWide(c.w, core.Encoding{})
		if err != nil {
			t.Fatal(err)
		}
		if i, _ := v.AsInt(); i.Big().Cmp(c.wire) != 0 {
			t.Errorf("%d is written as %v", c.w, i)
		}
		if back, err := fixtureb.DecodeWide(v); err != nil || back != c.w {
			t.Errorf("%v decodes as %v, %v", v, back, err)
		}
	}
	if _, err := fixtureb.DecodeWide(core.Int64(4)); err == nil {
		t.Error("4 is no case")
	}
	if !fixtureb.Wide(0).Wire().Equal(core.IntOf(0)) || fixtureb.Wide(0).Valid() {
		t.Error("the zero value is no case")
	}
}

// An error family's kinds are structs checkable with errors.As; a kind wrapping another package's error unwraps to it.
func TestErrorFamilies(t *testing.T) {
	var err error = fixtureb.OuterErrorWrap{Err: fixturea.InnerErrorGone{Name: core.PreviewOf("x")}}
	var outer fixtureb.OuterError
	if !errors.As(err, &outer) || outer.Kind() != fixtureb.OuterErrorKindWrap {
		t.Fatalf("not an OuterError: %v", err)
	}
	var gone fixturea.InnerErrorGone
	if !errors.As(err, &gone) || gone.Name.Head() != "x" {
		t.Fatalf("does not unwrap to its cause: %v", err)
	}
	var inner fixturea.InnerError
	if !errors.As(err, &inner) || inner.Kind() != fixturea.InnerErrorKindGone {
		t.Fatal("the cause is an InnerError")
	}
	bare := fixtureb.OuterErrorBare{Limit: core.Some(uint32(7)), Mode: fixturea.ModeOff}
	if bare.Error() != "Bare (limit: 7, mode: off)" {
		t.Errorf("message %q", bare.Error())
	}
	if (fixtureb.OuterErrorWrap{}).Error() == "" || (fixtureb.OuterErrorWrap{}).Unwrap() != nil {
		t.Error("a zero kind renders, and unwraps to nothing")
	}
	if len(fixtureb.AllOuterErrorKind()) != 2 {
		t.Error("every kind")
	}
}

// An error family round trips as its kind and fields, an error it wraps (another package's) as its own map; a pointer
// to a kind, or nil, is no kind; the kind is read before the map's other keys.
func TestErrorFamiliesRoundTrip(t *testing.T) {
	cases := []struct {
		err  fixtureb.OuterError
		json string
	}{
		{fixtureb.OuterErrorWrap{Err: fixturea.InnerErrorGone{Name: core.PreviewOf("x")}}, `{"error":{"kind":"Gone","name":{"head":"x","length":1}},"kind":"Wrap"}`},
		{fixtureb.OuterErrorWrap{Err: fixturea.InnerErrorBroken{What: "0f"}}, `{"error":{"kind":"Broken","what":"0f"},"kind":"Wrap"}`},
		{fixtureb.OuterErrorBare{Limit: core.Some(uint32(7)), Mode: fixturea.ModeOff}, `{"kind":"Bare","limit":7,"mode":"off"}`},
		{fixtureb.OuterErrorBare{Mode: fixturea.ModeOn}, `{"kind":"Bare","mode":"on"}`},
	}
	for _, c := range cases {
		v, err := fixtureb.EncodeOuterError(c.err, core.Encoding{})
		if err != nil {
			t.Fatalf("%v: %v", c.err, err)
		}
		if text, err := core.RenderJSONWithin(v, core.MaxEncodedBytes); err != nil || text != c.json {
			t.Errorf("%#v renders as %s, %v; want %s", c.err, text, err, c.json)
		}
		back, err := core.FromJSON(c.json, fixtureb.OuterErrorCodec{})
		if err != nil || back != c.err {
			t.Errorf("%s decodes as %#v, %v", c.json, back, err)
		}
	}
	noAlternative := func(name string) error {
		return core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonNoAlternative{ChoiceName: core.PreviewOf(name)}}
	}
	refused := []struct {
		x    fixtureb.OuterError
		want error
	}{
		{nil, noAlternative("OuterError")},
		{&fixtureb.OuterErrorBare{Mode: fixturea.ModeOn}, noAlternative("OuterError")},
		{fixtureb.OuterErrorWrap{}, noAlternative("InnerError")},
	}
	for _, c := range refused {
		if _, err := fixtureb.EncodeOuterError(c.x, core.Encoding{}); err != c.want {
			t.Errorf("%#v encodes: %#v, want %#v", c.x, err, c.want)
		}
	}
	_, err := core.FromJSON(`{"kind":"Wrap","error":{"kind":"Lost"}}`, fixtureb.OuterErrorCodec{})
	var failure core.DecodeFailure
	if !errors.As(err, &failure) || failure.Error() != `error.kind: "Lost" (UTF-8 length 4) is not an alternative` {
		t.Fatalf("an unknown inner kind: %v", err)
	}
	if r, ok := failure.Reason().(core.DecodeReasonUnknownTextAlternative); !ok || r.Actual != core.PreviewOf("Lost") {
		t.Errorf("an unknown inner kind: %#v", failure.Reason())
	}
}

// A family of one kind is a sealed interface of its one kind, its kinds a closed type of one: it round trips as its
// kind and fields, and a kind it does not have is refused under "kind".
func TestAFamilyOfOneKind(t *testing.T) {
	var n fixturea.Notice = fixturea.NoticeOnly{N: 2}
	if n.Kind() != fixturea.NoticeKindOnly || len(fixturea.AllNoticeKind()) != 1 {
		t.Fatalf("one kind: %v of %v", n.Kind(), fixturea.AllNoticeKind())
	}
	v, err := fixturea.EncodeNotice(n, core.Encoding{})
	if err != nil {
		t.Fatalf("%v: %v", n, err)
	}
	if text, err := core.RenderJSONWithin(v, core.MaxEncodedBytes); err != nil || text != `{"kind":"Only","n":2}` {
		t.Errorf("renders as %s, %v", text, err)
	}
	if back, err := core.FromJSON(`{"kind":"Only","n":2}`, fixturea.NoticeCodec{}); err != nil || back != n {
		t.Errorf("decodes as %#v, %v", back, err)
	}
	_, err = core.FromJSON(`{"kind":"Other","n":2}`, fixturea.NoticeCodec{})
	var failure core.DecodeFailure
	if !errors.As(err, &failure) {
		t.Fatalf("another kind: %v", err)
	}
	if r, ok := failure.Reason().(core.DecodeReasonUnknownTextAlternative); !ok || r.Actual != core.PreviewOf("Other") {
		t.Errorf("another kind: %#v", failure.Reason())
	}
}

// The constants are untyped: each takes the type of where it is used, if it fits.
func TestConstants(t *testing.T) {
	var small uint16 = fixtureb.MaxSmall
	var wide uint64 = fixtureb.MaxWide
	if small != 1024 || wide != 1<<64-1 {
		t.Fatal("constants")
	}
}

// Every model's decoder refuses with a DecodeFailure or accepts, and what it accepts it writes back.
func TestEveryFixtureModelRoundTripsWhatItDecodes(t *testing.T) {
	text, _ := core.Text("on")
	empty, _ := core.Map()
	for _, m := range models() {
		for _, v := range []core.Value{core.Null(), core.Int64(3), text, empty} {
			again, err := m.roundTrip(v)
			var failure core.DecodeFailure
			if err == nil && !again.Equal(v) {
				t.Errorf("%s: %v round trips as %v", m.rule, v, again)
			} else if err != nil && !errors.As(err, &failure) {
				t.Errorf("%s: refused with %T", m.rule, err)
			}
		}
	}
}
