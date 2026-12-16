package core

import (
	"math/big"
	"testing"
)

// Each kind's node count, and its weight beside it: null, booleans, integers (however wide), texts and byte strings
// are one node, a rational two, an array one plus its items', a map one plus one per key and its value's. The count is
// the same for the value built and for the value decoded from its encoding, and never exceeds the weight.
func TestNodeCountOfEachKind(t *testing.T) {
	m := must(t)
	third, ok := RationalOf(big.NewInt(1), big.NewInt(3))
	if !ok {
		t.Fatal("1/3")
	}
	wide := m(Integer(new(big.Int).Lsh(big.NewInt(1), 200)))
	inner := m(Array(Bool(true), third))
	cases := []struct {
		name          string
		value         Value
		nodes, weight uint64
	}{
		{"null", Null(), 1, 1},
		{"boolean", Bool(false), 1, 1},
		{"small integer", Int64(-7), 1, 1},
		{"wide integer", wide, 1, 4},
		{"rational", third, 2, 2},
		{"text", m(Text("héllo")), 1, 7},
		{"empty text", m(Text("")), 1, 1},
		{"byte string", Bytes([]byte{1, 2, 3}), 1, 4},
		{"empty array", m(Array()), 1, 1},
		{"array", inner, 4, 4},
		{"nested array", m(Array(Int64(1), inner, m(Text("ab")))), 7, 9},
		{"empty map", m(Map()), 1, 1},
		{"map", m(Map(Entry{"a", Int64(1)}, Entry{"bc", inner})), 8, 11},
		{"map dropping a null", m(Map(Entry{"a", Null()}, Entry{"b", Bool(true)})), 3, 4},
		{"array of a map", m(Array(m(Map(Entry{"k", third})), wide)), 6, 10},
	}
	for _, c := range cases {
		if got := c.value.Nodes(); got != c.nodes {
			t.Errorf("%s: nodes %d, want %d", c.name, got, c.nodes)
		}
		if got := c.value.Weight(); got != c.weight {
			t.Errorf("%s: weight %d, want %d", c.name, got, c.weight)
		}
		if c.value.Nodes() > c.value.Weight() {
			t.Errorf("%s: nodes %d exceed weight %d", c.name, c.value.Nodes(), c.value.Weight())
		}
		decoded, err := Decode(mustBytes(t)(Encode(c.value)))
		if err != nil {
			t.Fatalf("%s: decode: %#v", c.name, err)
		}
		if got := decoded.Nodes(); got != c.nodes {
			t.Errorf("%s: decoded nodes %d, want %d", c.name, got, c.nodes)
		}
	}
}

// Must on an encoding.
func mustBytes(t *testing.T) func([]byte, error) []byte {
	return func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatalf("%#v", err)
		}
		return b
	}
}

// A shared part counts every time it occurs, and the count saturates at MaxWeight as the weight does, never wrapping.
func TestNodeCountCountsSharedPartsAndSaturates(t *testing.T) {
	m := must(t)
	// k levels of [v, v] over null: 2^(k+1) - 1 nodes, each of weight one, so the count is the weight. At 62 levels
	// the count is exactly MaxWeight; at 63, 2^64 - 1 would still fit a uint64, and at 64 it would wrap.
	v := Null()
	for k := range 65 {
		want := MaxWeight
		if k <= 62 {
			want = uint64(1)<<(k+1) - 1
		}
		if got := v.Nodes(); got != want {
			t.Errorf("%d levels: nodes %d, want %d", k, got, want)
		}
		if v.Nodes() != v.Weight() {
			t.Errorf("%d levels: nodes %d, weight %d", k, v.Nodes(), v.Weight())
		}
		if k < 64 {
			v = m(Array(v, v))
		}
	}
	// k levels of {"a": v, "b": v} over a boolean: 2^(k+2) - 3 nodes, under the weight; saturated from 62 levels.
	w := Bool(true)
	for k := range 64 {
		want := MaxWeight
		if k <= 61 {
			want = uint64(1)<<(k+2) - 3
		}
		if got := w.Nodes(); got != want {
			t.Errorf("map, %d levels: nodes %d, want %d", k, got, want)
		}
		if w.Nodes() > w.Weight() {
			t.Errorf("map, %d levels: nodes %d exceed weight %d", k, w.Nodes(), w.Weight())
		}
		w = m(Map(Entry{"a", w}, Entry{"b", w}))
	}
}
