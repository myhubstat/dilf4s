package core

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// A rendering that fills the budget exactly elides nothing; one byte more is elided as "…", however the text that
// passes the budget is split.
func TestShowElidesOnlyWhatPassesTheBudget(t *testing.T) {
	cases := []struct {
		name  string
		texts []string
		want  string
	}{
		{"exactly the budget", []string{"abc", "de"}, "abcde"},
		{"one byte more, in the next text", []string{"abc", "de", "f"}, "abcde…"},
		{"one byte more, in the same text", []string{"abc", "def"}, "abcde…"},
		{"an empty text after the budget is filled", []string{"abcde", ""}, "abcde"},
		{"cut before a code point", []string{"abcd", "é"}, "abcd…"},
		{"nothing after the cut", []string{"abcdef", "g"}, "abcde…"},
	}
	for _, c := range cases {
		s := Show{left: 5}
		for _, x := range c.texts {
			s.Text(x)
		}
		if got := s.b.String(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	full := Show{left: 5}
	full.Text("abcde")
	if full.Spent() {
		t.Error("a rendering that fills the budget exactly is not spent")
	}
	if full.Open(0, "R{") || full.b.String() != "abcde…" {
		t.Errorf("a record after the budget is filled: %q", full.b.String())
	}
}

// Text, bytes and a map's keys are read only as far as the budget shows them: a 16 MiB one formats within a few
// budgets' allocations, cut to the budget.
func TestShowReadsTextBytesAndKeysOnlyAsFarAsTheBudget(t *testing.T) {
	long := strings.Repeat("é", 8<<20)
	bytes := []byte(long)
	keyed := TextMapFrom(map[string]int{long: 1})
	cases := []struct {
		name string
		show func() string
		head string
	}{
		{"text", func() string { return ShowOf(Some(long)) }, "éé"},
		{"bytes", func() string { return ShowOf(Some(bytes)) }, "[195 169"},
		{"a key", func() string { return ShowOf(keyed) }, `{"éé`},
	}
	for _, c := range cases {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		out := c.show()
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Errorf("%s: %d bytes allocated", c.name, allocated)
		}
		if len(out) > DebugBudget+len("…") || !strings.HasSuffix(out, "…") || !strings.HasPrefix(out, c.head) {
			t.Errorf("%s: %d bytes, %q…%q", c.name, len(out), out[:min(len(out), 16)], out[max(0, len(out)-8):])
		}
	}
}

// A map's key, quoted only as far as the budget shows it, shows as the prefix of its whole quoted form that the budget
// holds, whatever the key holds: continuation bytes alone, a code point cut short, controls, or U+FFFD itself.
func TestShowQuotesAKeyAsItsWholeQuotedFormWithinTheBudget(t *testing.T) {
	keys := []string{
		strings.Repeat("\x80", 40),
		strings.Repeat("é\x80\xff", 12),
		strings.Repeat("\xe2\x82", 15) + "x",
		strings.Repeat("é", 20),
		strings.Repeat("😀", 10),
		strings.Repeat("\x00\n", 12),
		strings.Repeat("�", 12),
	}
	for _, k := range keys {
		m, err := NewTextMap(TextEntry[int]{Key: k, Value: 1})
		if err != nil {
			t.Fatalf("%q: %v", k, err)
		}
		for budget := 0; budget <= len(strconv.Quote(k))+8; budget++ {
			s := Show{left: budget}
			ShowTextMapOf(ShowValue[int])(&s, 0, m)
			whole := Show{left: budget}
			whole.Text("{")
			whole.Text(strconv.Quote(k) + ": ")
			whole.Text("1")
			whole.Text("}")
			if got, want := s.b.String(), whole.b.String(); got != want {
				t.Errorf("%q within %d bytes: %q, want %q", k, budget, got, want)
			}
		}
	}
}

// A pointer to an Optional or a TextMap, which an Optional may hold, shows what it points to, and a nil one "nil",
// never followed: each one's ShowAt has a value receiver, which the pointer's method set holds too.
func TestAPointerToAnOptionalOrATextMapIsShownAndANilOneIsNotFollowed(t *testing.T) {
	inner := Some(3)
	m := TextMapFrom(map[string]int{"a": 1})
	cases := []struct {
		name string
		x    Shower
		want string
	}{
		{"a nil Optional", Some((*Optional[int])(nil)), "nil"},
		{"an Optional", Some(&inner), "&3"},
		{"a nil TextMap", Some((*TextMap[int])(nil)), "nil"},
		{"a TextMap", Some(&m), `&{"a": 1}`},
	}
	for _, c := range cases {
		if got := ShowOf(c.x); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if got := fmt.Sprint(c.x); got != c.want {
			t.Errorf("%s through fmt: %s, want %s", c.name, got, c.want)
		}
	}
}
