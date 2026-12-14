package core

import "fmt"

// Optional is a value that may be absent: a model's optional field, or an error's. The zero Optional is absent. It
// holds its value by value, so it never aliases a caller's variable (as a pointer would), and reading it cannot
// dereference nil.
type Optional[T any] struct {
	value T
	ok    bool
}

// Some is the present value v.
func Some[T any](v T) Optional[T] { return Optional[T]{value: v, ok: true} }

// None is the absent value.
func None[T any]() Optional[T] { return Optional[T]{} }

// Get is the value and true when present, else the zero T and false.
func (o Optional[T]) Get() (T, bool) { return o.value, o.ok }

// IsSome reports whether the value is present.
func (o Optional[T]) IsSome() bool { return o.ok }

// OrElse is the value when present, else d.
func (o Optional[T]) OrElse(d T) T {
	if o.ok {
		return o.value
	}
	return d
}

// ShowAt shows the value when present, else "none" (Show): a value that shows itself (a recursive model's record) at
// depth, anything else by ShowValue. An Optional holds a value of any type, so one holding a slice of records shows
// the slice as fmt formats it, each record within its own bound, as fmt formats any slice of them.
func (o Optional[T]) ShowAt(s *Show, depth int) { ShowOptionalOf(ShowValue[T])(s, depth, o) }

// ShowPointer shows the Optional o points to, depth levels in, or "nil": a nil one is never followed (PointerShower).
func (o *Optional[T]) ShowPointer(s *Show, depth int) {
	ShowPointerOf(ShowValue[Optional[T]])(s, depth, o)
}

// String is the value's own form when present, else "none", within DebugBudget bytes (ShowOf).
func (o Optional[T]) String() string { return ShowOf(o) }

// Format writes String under verb as fmt formats a string, so that no verb has fmt walk the value's unexported field,
// which would bypass a recursive model's own bounded Format.
func (o Optional[T]) Format(f fmt.State, verb rune) { FormatShown(f, verb, o) }
