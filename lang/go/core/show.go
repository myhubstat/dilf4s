package core

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Shower is what shows itself into a Show: each record of a generated recursive model's cycle (a JlvmExpr's, a
// SigmaProposition's), and Optional and TextMap, which may hold one; and a generated text choice (a JlvmOp, a
// SigmaType) and a union's wrapper of another package's alternative, which a caller may build of any length.
type Shower interface {
	// ShowAt writes the value into s, depth levels of a recursive model's records into what is shown.
	ShowAt(s *Show, depth int)
}

// PointerShower is a pointer to a Shower, which a choice or an Optional may hold though it is no alternative: it shows
// what it points to, or "nil", so that a nil one is never followed. Every generated and core Shower's ShowAt has a value
// receiver, which a pointer's method set holds too, so each one's pointer is a PointerShower, which ShowValue meets
// first. A caller's own Shower whose pointer is no PointerShower has its ShowAt called on a pointer, nil or not.
type PointerShower interface {
	// ShowPointer writes what the pointer points to into s, depth levels in, or "nil".
	ShowPointer(s *Show, depth int)
}

// Show is a bounded diagnostic rendering in progress, as a generated recursive model's String writes it: at most
// DebugDepth levels of the model's records and DebugBudget bytes, the rest elided as "…", as a Value's String bounds
// itself. A model built deeper than any stack holds is shown recursing at most DebugDepth levels, and one sharing a
// part at each level within the budget. fmt's own walk of a struct recurses once per level, so each such record formats
// itself (Format) through one.
type Show struct {
	b    strings.Builder
	left int
	// cut reports whether something was elided for the budget, and "…" written in its place: nothing more is written.
	cut bool
}

// ShowOf is x shown, from depth 0, within DebugDepth levels and DebugBudget bytes.
func ShowOf(x Shower) string {
	s := Show{left: DebugBudget}
	x.ShowAt(&s, 0)
	return s.b.String()
}

// FormatShown writes ShowOf(x) under verb as fmt formats a string: what a Shower's Format does, so that no verb has
// fmt walk its fields.
func FormatShown(f fmt.State, verb rune, x Shower) {
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), ShowOf(x))
}

// Spent reports whether the budget is spent: something was elided, and nothing more is written. A rendering that fills
// the budget exactly is not spent until more is written, which is then elided.
func (s *Show) Spent() bool { return s.cut }

// Text writes t, or as much of it as the budget holds, cut before a code point, and then "…".
func (s *Show) Text(t string) {
	if s.cut {
		return
	}
	if len(t) <= s.left {
		s.b.WriteString(t)
		s.left -= len(t)
		return
	}
	cut := s.left
	for cut > 0 && !utf8.RuneStart(t[cut]) {
		cut--
	}
	s.b.WriteString(t[:cut])
	s.b.WriteString("…")
	s.left, s.cut = 0, true
}

// prefix is t, or its first n+utf8.UTFMax bytes: as much of t as its quoted form (strconv.Quote) can show within n
// bytes. Each byte t holds, valid or not, is at least one byte of that form, and every code point decoded from the
// prefix that starts within its first n+1 bytes is decoded from t alike, so the two forms agree on their first n+2
// bytes, whatever t holds: the cut needs no code point boundary, which a t of continuation bytes alone would lack.
func prefix(t string, n int) string {
	if len(t) <= n+utf8.UTFMax {
		return t
	}
	return t[:n+utf8.UTFMax]
}

// Open begins a record of a recursive model depth levels in, writing head, and reports whether its fields are shown:
// from DebugDepth levels on it is "…" and they are not, nor once the budget is spent.
func (s *Show) Open(depth int, head string) bool {
	if s.Spent() {
		return false
	}
	if depth >= DebugDepth {
		s.Text("…")
		return false
	}
	s.Text(head)
	return !s.Spent()
}

// ShowValue shows v: a Shower shows itself, depth levels in, and a PointerShower what it points to; text (a generated
// text choice shows itself so) and bytes as fmt formats them with %v, read only as far as the budget holds; anything
// else as fmt formats it, whole, then cut to the budget, costing its own size. A record of a recursive model fmt
// reaches inside such a value (a slice of them, or a record of no cycle holding one) formats itself, within its own
// bound, as fmt formats each element of a slice.
func ShowValue[T any](s *Show, depth int, v T) {
	if s.Spent() {
		return
	}
	switch x := any(v).(type) {
	case PointerShower:
		x.ShowPointer(s, depth)
	case Shower:
		x.ShowAt(s, depth)
	case string:
		s.Text(x)
	case []byte:
		// each byte but the last is at least two bytes of its form, so half as many bytes as the budget holds fill it
		s.Text(fmt.Sprint(x[:min(len(x), s.left/2+1)]))
	default:
		s.Text(fmt.Sprint(v))
	}
}

// ShowSliceOf shows a slice as "[a, b]", each element by elem, at the slice's depth; none past the budget is read.
func ShowSliceOf[T any](elem func(*Show, int, T)) func(*Show, int, []T) {
	return func(s *Show, depth int, xs []T) {
		s.Text("[")
		for i, x := range xs {
			if s.Spent() {
				return
			}
			if i > 0 {
				s.Text(", ")
			}
			elem(s, depth, x)
		}
		s.Text("]")
	}
}

// ShowPointerOf shows a pointer as "&" and what it points to, by elem, or "nil".
func ShowPointerOf[T any](elem func(*Show, int, T)) func(*Show, int, *T) {
	return func(s *Show, depth int, p *T) {
		if p == nil {
			s.Text("nil")
			return
		}
		s.Text("&")
		elem(s, depth, *p)
	}
}

// ShowOptionalOf shows an Optional as its value, by elem, or "none".
func ShowOptionalOf[T any](elem func(*Show, int, T)) func(*Show, int, Optional[T]) {
	return func(s *Show, depth int, o Optional[T]) {
		if !o.ok {
			s.Text("none")
			return
		}
		elem(s, depth, o.value)
	}
}

// ShowTextMapOf shows a TextMap as `{"k": v}`, in its key order, each value by elem; none past the budget is read.
func ShowTextMapOf[T any](elem func(*Show, int, T)) func(*Show, int, TextMap[T]) {
	return func(s *Show, depth int, m TextMap[T]) {
		s.Text("{")
		for i, k := range m.keys {
			if s.Spent() {
				return
			}
			if i > 0 {
				s.Text(", ")
			}
			// a key quoted only as far as the budget can show it
			s.Text(strconv.Quote(prefix(k, s.left)) + ": ")
			elem(s, depth, m.vals[i])
		}
		s.Text("}")
	}
}
