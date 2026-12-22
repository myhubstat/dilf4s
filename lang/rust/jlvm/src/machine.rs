//! The evaluation rules as small steps, run by an explicit continuation stack (`Machine.scala`: `Semantics` and the
//! `direct` driver).
//!
//! The reference writes each node's behaviour as `Step`s whose continuations are closures. Here every closure is a
//! named variant: [`Then`] for the work a `Charge` pays for, [`Kont`] for what `Eval` does with a value. Each variant
//! cites the reference line it ports, so the order of charges (which decides the gas of an out-of-gas run) can be read
//! off side by side. The driver keeps the continuations on a `Vec`; nothing recurses on the program or the data.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use dilf4s_core::{Preview, Value};

use dilf4s_core::value::{Array, MapShape, Text};

use crate::ast::VarRef;
use crate::crypto::{self, CryptoBackend};
use crate::error::{
    ArgumentCount, Construct, DomainReason, JlvmError, LimitReason, MalformedReason, OperationForm, Raise, Role, Site,
    ValueKind,
};
use crate::gas::{Gas, GasSchedule};
use crate::node::{self, Checked, Iteration, Logical, NameId, Names, Node, Segments};
use crate::op::Op;
use crate::ops::{self, Joining};
use crate::ratio::Ratio;
use crate::values::{self, ComputedPath, Probe, Segment, path_segments, segment_count, truthy, walk, written};

/// Lint findings recorded during evaluation, `jlvm-errors.cddl`'s generated `jlvm-warning`. They never change a result
/// or its gas. A path is the caller's, so it is held as a preview (docs/specs/conformance.md section 8): two long paths
/// that share their preview count as one warning.
pub use dilf4s_core::generated::jlvm_errors::JlvmWarning as Warning;

/// At most this many distinct warnings are kept per evaluation.
pub const MAX_WARNINGS: usize = dilf4s_core::generated::limits::as_usize::JLVM_MAX_WARNINGS;

/// Gas used so far, against the limit; and the distinct warnings so far.
struct Meter {
    used: Gas,
    limit: Gas,
    warnings: Vec<Warning>,
}

impl Meter {
    fn warn(&mut self, w: Warning) {
        if self.warnings.len() < MAX_WARNINGS && !self.warnings.contains(&w) {
            self.warnings.push(w);
        }
    }
}

// ------------------------------------------------------------------------------------------------ scope

/// A `$` binding of a `let` or a callback in scope: its value, the name it binds, and the binding of that name it
/// shadows, which is innermost again once it goes out of scope.
struct Binding {
    value: Value,
    name: NameId,
    shadows: Option<usize>,
}

/// An enclosing callback's contribution to plain paths (`Machine.scala` `Frame`).
enum Frame {
    Element(Value),
    Accumulating(Value, Value),
}

impl Frame {
    /// The levels a plain path's lookup in this frame searches (`Machine.scala` `Scope.levels`): a map element's
    /// [`crate::gas::levels`], as `get` pays; any other frame compares its key with at most two names.
    fn levels(&self) -> u64 {
        match self {
            Self::Element(Value::Map(m)) => crate::gas::levels(len_u64(m.len())),
            Self::Element(_) | Self::Accumulating(_, _) => 0,
        }
    }

    /// What `""` reads.
    fn element(&self) -> &Value {
        match self {
            Self::Element(v) | Self::Accumulating(v, _) => v,
        }
    }

    /// The value this frame binds to `key`, if it binds it.
    fn lookup(&self, key: &Probe<'_>) -> Option<&Value> {
        match self {
            Self::Element(v @ Value::Map(_)) => key.step(v),
            Self::Accumulating(c, _) if key.segment() == Segment::Text("current") => Some(c),
            Self::Accumulating(_, a) if key.segment() == Segment::Text("accumulator") => Some(a),
            Self::Element(_) | Self::Accumulating(_, _) => None,
        }
    }
}

struct Frames {
    frame: Frame,
    parent: Option<Rc<Frames>>,
}

/// What a node sees of plain paths (`Machine.scala` `Scope`): inside callbacks, the enclosing frames. Its `$` bindings
/// are the machine's ([`Machine::binding`]).
#[derive(Clone)]
struct Scope {
    frames: Option<Rc<Frames>>,
    frame_count: u64,
    /// The levels a plain path's lookup searches across the frames (`Machine.scala` `Scope.levels`).
    frame_levels: u64,
}

impl Scope {
    fn frames(&self) -> impl Iterator<Item = &Frame> {
        core::iter::successors(self.frames.as_deref(), |f| f.parent.as_deref()).map(|f| &f.frame)
    }

    fn enter(&self, frame: Frame) -> Self {
        Self {
            frame_levels: self.frame_levels.saturating_add(frame.levels()),
            frames: Some(Rc::new(Frames { frame, parent: self.frames.clone() })),
            frame_count: self.frame_count.saturating_add(1),
        }
    }

    /// What the empty path reads: the innermost element, or the data outside callbacks.
    fn element<'s>(&'s self, data: &'s Value) -> &'s Value {
        self.frames().next().map_or(data, Frame::element)
    }

    /// The innermost frame binding a plain path's first key, and whether the path is ambiguous: an outer frame or the
    /// data also binds that key.
    fn binding<'s>(&'s self, data: &Value, first: &Probe<'_>) -> Option<(&'s Value, bool)> {
        let mut bound = self.frames().filter_map(|f| f.lookup(first));
        let inner = bound.next()?;
        Some((inner, bound.next().is_some() || first.step(data).is_some_and(|v| *v != Value::Null)))
    }
}

/// A plain data path (`Scope.resolve`): `""` is the innermost element, or the data outside callbacks. Otherwise the
/// path is read from the innermost frame binding its first key, else from the data; it is ambiguous when an outer frame
/// or the data also binds that key.
fn resolve<'s, 'p>(
    data: &'s Value,
    scope: &'s Scope,
    path: impl IntoIterator<Item = Segment<'p>>,
) -> (&'s Value, bool) {
    let mut path = path.into_iter();
    let Some(first) = path.next() else {
        return (scope.element(data), false);
    };
    let digits = core::cell::OnceCell::new();
    let first = Probe::new(first, &digits);
    match scope.binding(data, &first) {
        Some((inner, ambiguous)) => (walk(Some(inner), path), ambiguous),
        None => (walk(first.step(data), path), false),
    }
}

// ------------------------------------------------------------------------------------------------ steps

/// A path being read: the program's own, with its `$name`'s number if the program binds the name, or one computed at
/// run time, whose `$name` is looked up once its read is paid for ([`Machine::number`]).
enum PathRef<'a> {
    Static(&'a VarRef, Option<NameId>),
    Owned(VarRef),
}

impl PathRef<'_> {
    fn get(&self) -> &VarRef {
        match self {
            Self::Static(r, _) => r,
            Self::Owned(r) => r,
        }
    }
}

/// The nodes `all` evaluates left to right: arguments or items, or an object's field values.
#[derive(Clone, Copy)]
enum Args<'a> {
    Nodes(&'a [Node]),
}

impl<'a> Args<'a> {
    fn get(self, i: usize) -> Option<&'a Node> {
        match self {
            Self::Nodes(ns) => ns.get(i),
        }
    }
}

/// What `all` continues with once every argument is evaluated.
#[derive(Clone, Copy)]
enum AllThen<'a> {
    /// `Machine.scala:145`
    Array,
    /// `Machine.scala:150`
    Object(&'a MapShape),
    /// `Machine.scala:156`
    Strict(Op),
    /// `Machine.scala:222-225`
    Lookup(Op),
    /// `Machine.scala:233-234`
    Crypto(Op),
}

/// What a callback form does with its evaluated collection (`Machine.scala:186`, `:192`, `:210`).
enum CollThen<'a> {
    Each { kind: Iteration, body: &'a Node, scope: Scope },
    Quorum { body: &'a Node, min: Option<&'a Node>, scope: Scope },
    Fold { body: &'a Node, init: Option<&'a Node>, scope: Scope },
}

impl CollThen<'_> {
    fn scope(&self) -> &Scope {
        match self {
            Self::Each { scope, .. } | Self::Quorum { scope, .. } | Self::Fold { scope, .. } => scope,
        }
    }
}

/// A callback's collection: the array itself, shared (cloning it is O(1)).
type Elements = dilf4s_core::value::Array;

/// The work a `Charge` pays for: each is the reference's `() => Step` thunk at the cited line.
enum Then<'a> {
    /// `Machine.scala:113`
    Done(Value),
    /// `Machine.scala:256`: reads a path already paid for.
    Lookup { path: PathRef<'a>, default: Option<&'a Value>, scope: Scope },
    /// `Machine.scala:126`: parses a computed text path, already paid for.
    ParsePath { text: Text, default: Option<&'a Value>, scope: Scope },
    /// `Machine.scala:138`: converts a computed array path's segments, already paid for.
    SegmentPath { segments: Array, default: Option<&'a Value>, scope: Scope },
    /// `Machine.scala:145`, `:150`, `:156`, `:222`, `:233`: evaluates the arguments.
    All { args: Args<'a>, scope: Scope, then: AllThen<'a> },
    /// `Machine.scala:156`, `:167`: the operation, after its size charge.
    Operate { op: Op, vs: Vec<Value> },
    /// `Machine.scala:167`: a spread's operation, after its size charge, on its array's elements.
    OperateOn { op: Op, array: Array },
    /// `Machine.scala:163`
    SpreadArg { op: Op, arg: &'a Node, scope: Scope },
    /// `Machine.scala:173`
    Cond { branches: &'a [(Node, Node)], otherwise: &'a Node, scope: Scope },
    /// `Machine.scala:335`: tests condition `j`, after its element charge.
    CondTest { branches: &'a [(Node, Node)], j: usize, otherwise: &'a Node, scope: Scope },
    /// `Machine.scala:175`
    Logic { kind: Logical, args: &'a [Node], scope: Scope },
    /// `Machine.scala:182`
    Bind { node: &'a node::Bindings, body: &'a Node, scope: Scope },
    /// `Machine.scala:186`, `:192`, `:210`: evaluates the collection.
    Collection { op: Op, over: &'a Node, then: CollThen<'a> },
    /// `Machine.scala:375`: the collection's elements, after their charge.
    Proceed { then: CollThen<'a>, vs: Elements },
    /// `Machine.scala:399`: one run of a `map`/`filter`/`all`/`none`/`find`/`count` body.
    IterRun {
        kind: Iteration,
        vs: Elements,
        body: &'a Node,
        scope: Scope,
        i: usize,
        acc: Vec<Value>,
        picked: Vec<usize>,
        n: u64,
    },
    /// `Machine.scala:427`
    QuorumRun { vs: Elements, body: &'a Node, scope: Scope, min: u64, i: usize, n: u64 },
    /// `Machine.scala:438`
    FoldRun { vs: Elements, body: &'a Node, scope: Scope, i: usize, acc: Value },
    /// `Machine.scala:325-326`: one step of `+` or `*`, after its accumulator's charge.
    Accumulate { op: Op, rest: Vec<Ratio>, i: usize, acc: Ratio },
    /// `Machine.scala` `extremum`: one comparison of `min` or `max`, after its accumulator's charge.
    Extremum { op: Op, rest: Vec<(Ratio, Value)>, i: usize, acc: (Ratio, Value) },
    /// `Machine.scala:308`: renders `join`'s pieces, after the rendering charge.
    JoinPieces { vs: Vec<Value> },
    /// `Machine.scala:308`: builds a `join`, after its separators' charge.
    JoinBuild { j: Joining },
    /// `Machine.scala:310`
    Cat { vs: Vec<Value> },
    /// `Machine.scala:225`
    LookupRun { op: Op, vs: Vec<Value>, scope: Scope },
    /// `Machine.scala:234`
    CryptoRun { op: Op, vs: Vec<Value> },
}

/// What `Eval` does with the value: each is the reference's `CanonicalValue => Step` at the cited line.
enum Kont<'a> {
    /// `Eval(n, s, Done(_))`: the value is the result.
    Return,
    /// `Machine.scala:122-141`
    ReadAt { default: Option<&'a Value>, scope: Scope },
    /// `Machine.scala:107`
    All { args: Args<'a>, i: usize, acc: Vec<Value>, scope: Scope, then: AllThen<'a> },
    /// `Machine.scala:166-169`
    Spread { op: Op },
    /// `Machine.scala:335`
    CondTest { branches: &'a [(Node, Node)], j: usize, otherwise: &'a Node, scope: Scope },
    /// `Machine.scala:351-358`
    Logic { kind: Logical, args: &'a [Node], i: usize, scope: Scope },
    /// `Machine.scala:363`: binding `i`'s value, of the name numbered `name`.
    BindValue { node: &'a node::Bindings, body: &'a Node, name: NameId, i: usize, outer: Scope },
    /// The `let` body's value: its bindings go out of scope.
    BindDone { node: &'a node::Bindings },
    /// `Machine.scala:374-378`
    Collection { op: Op, then: CollThen<'a> },
    /// `Machine.scala:197-200`
    QuorumMin { vs: Elements, body: &'a Node, scope: Scope },
    /// `Machine.scala:212`
    FoldInit { vs: Elements, body: &'a Node, scope: Scope },
    /// `Machine.scala:403-414`
    IterBody {
        kind: Iteration,
        vs: Elements,
        body: &'a Node,
        scope: Scope,
        i: usize,
        acc: Vec<Value>,
        picked: Vec<usize>,
        n: u64,
    },
    /// `Machine.scala:427`
    QuorumBody { vs: Elements, body: &'a Node, scope: Scope, min: u64, i: usize, n: u64 },
    /// `Machine.scala:438`
    FoldBody { vs: Elements, body: &'a Node, scope: Scope, i: usize },
}

/// One step of evaluation (`Machine.scala` `Step`).
enum Step<'a> {
    Done(Value),
    Fail(JlvmError),
    /// Pay, then do the work: nothing is done before it is paid for.
    Charge(Gas, Then<'a>),
    /// Evaluate the node, then continue with its value.
    Eval(&'a Node, Scope, Kont<'a>),
    /// Record a warning (free), then finish with the value.
    Note(Warning, Value),
}

fn result<'a>(r: Result<Value, JlvmError>) -> Step<'a> {
    r.map_or_else(Step::Fail, Step::Done)
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

// ------------------------------------------------------------------------------------------------ the machine

/// One evaluation's state: the inputs, the meter, and the `$` bindings in scope. Those of `let`s and callbacks are a
/// stack, outermost first: a `let`'s bindings go out of scope when its body returns, a callback's when a run of its body
/// does, and evaluation is depth-first. Beside it, each name the program binds ([`Names`]) has its innermost binding,
/// so a read finds it in one step at any depth; a binding going out of scope restores the one it shadowed.
pub(crate) struct Machine<'a> {
    schedule: GasSchedule,
    backend: &'a dyn CryptoBackend,
    data: &'a Value,
    env: &'a BTreeMap<String, Value>,
    names: &'a Names,
    bound: Vec<Binding>,
    innermost: Vec<Option<usize>>,
    /// How many of the bindings in `bound` are of names only a `let` binds ([`NameId::is_callback_name`]).
    let_names_bound: usize,
    meter: Meter,
}

/// What an evaluation ends with: the gas used, the value or error, and the warnings.
pub(crate) struct Ran {
    pub(crate) used: Gas,
    pub(crate) result: Result<Value, JlvmError>,
    pub(crate) warnings: Vec<Warning>,
}

impl<'a> Machine<'a> {
    pub(crate) fn run(
        schedule: GasSchedule,
        backend: &'a dyn CryptoBackend,
        program: &'a Checked,
        data: &'a Value,
        env: &'a BTreeMap<String, Value>,
        limit: Gas,
        inputs: Gas,
    ) -> Ran {
        let mut m = Machine {
            schedule,
            backend,
            data,
            env,
            names: &program.names,
            bound: Vec::new(),
            innermost: Vec::new(),
            let_names_bound: 0,
            meter: Meter { used: inputs, limit, warnings: Vec::new() },
        };
        let scope = Scope { frames: None, frame_count: 0, frame_levels: 0 };
        let result = m.drive(&program.root, scope);
        Ran { used: m.meter.used, result, warnings: m.meter.warnings }
    }

    /// The direct driver (`Machine.direct`): the step, an explicit stack of continuations, and the meter.
    fn drive(&mut self, root: &'a Node, scope: Scope) -> Result<Value, JlvmError> {
        let mut ks: Vec<Kont<'a>> = Vec::new();
        let mut step = self.start(root, scope);
        loop {
            step = match step {
                Step::Done(v) => match ks.pop() {
                    Some(k) => self.resume(k, v),
                    None => return Ok(v),
                },
                Step::Fail(e) => return Err(e),
                Step::Charge(g, then) => {
                    let total = self.meter.used.plus(g);
                    if total <= self.meter.limit {
                        self.meter.used = total;
                        self.after(then)
                    } else {
                        self.meter.used = self.meter.limit;
                        return Err(JlvmError::OutOfGas {
                            required: total.value(),
                            available: self.meter.limit.value(),
                        });
                    }
                }
                Step::Eval(n, s, k) => {
                    if !matches!(k, Kont::Return) {
                        ks.push(k);
                    }
                    self.start(n, s)
                }
                Step::Note(w, v) => {
                    self.meter.warn(w);
                    Step::Done(v)
                }
            };
        }
    }

    /// The gas left: what a charge can still be paid from.
    fn left(&self) -> Gas {
        Gas::new(self.meter.limit.value().saturating_sub(self.meter.used.value()))
    }

    fn base(&self, op: Op) -> Gas {
        self.schedule.base(op)
    }

    fn sized(&self, op: Op, vs: &[Value]) -> Gas {
        self.schedule.sized(op, vs)
    }

    /// `Semantics.start` (`Machine.scala:111-237`).
    fn start(&self, node: &'a Node, scope: Scope) -> Step<'a> {
        let s = &self.schedule;
        match node {
            Node::Const(v) => Step::Charge(s.literal, Then::Done(v.clone())),
            Node::Read(r, d, segments, name) => self.read_static(r, d.as_deref(), *segments, *name, scope),
            Node::ReadAt(path, d) => Step::Eval(path, scope.clone(), Kont::ReadAt { default: d.as_ref(), scope }),
            Node::ArrayOf(items) => Step::Charge(
                s.literal.plus(s.element.times(len_u64(items.len()))),
                Then::All { args: Args::Nodes(items), scope, then: AllThen::Array },
            ),
            Node::ObjectOf(shape, fields) => Step::Charge(
                s.literal.plus(s.element.times(len_u64(fields.len()))),
                Then::All { args: Args::Nodes(fields), scope, then: AllThen::Object(shape) },
            ),
            Node::Strict(op, args) => {
                Step::Charge(self.base(*op), Then::All { args: Args::Nodes(args), scope, then: AllThen::Strict(*op) })
            }
            Node::Spread(op, arg) => Step::Charge(self.base(*op), Then::SpreadArg { op: *op, arg, scope }),
            Node::Cond(branches, otherwise) => {
                Step::Charge(self.base(Op::If), Then::Cond { branches, otherwise, scope })
            }
            Node::Logic(kind, args) => Step::Charge(self.base(kind.op()), Then::Logic { kind: *kind, args, scope }),
            // each binding is an insertion into the scope, paid like a field of an object literal, and like a path
            // segment once more per KeyBlock of its name
            Node::Bind(b, body) => Step::Charge(
                self.base(Op::Let).plus(s.element.times(b.name_segments)),
                Then::Bind { node: b, body, scope },
            ),
            Node::Each(kind, over, body) => Step::Charge(
                self.base(kind.op()),
                Then::Collection { op: kind.op(), over, then: CollThen::Each { kind: *kind, body, scope } },
            ),
            Node::Quorum(over, body, min) => Step::Charge(
                self.base(Op::Some),
                Then::Collection { op: Op::Some, over, then: CollThen::Quorum { body, min: min.as_deref(), scope } },
            ),
            Node::Fold(over, body, init) => Step::Charge(
                self.base(Op::Reduce),
                Then::Collection { op: Op::Reduce, over, then: CollThen::Fold { body, init: init.as_deref(), scope } },
            ),
            Node::Lookup(op, args) => {
                Step::Charge(self.base(*op), Then::All { args: Args::Nodes(args), scope, then: AllThen::Lookup(*op) })
            }
            Node::Crypto(op, args) => {
                Step::Charge(self.base(*op), Then::All { args: Args::Nodes(args), scope, then: AllThen::Crypto(*op) })
            }
        }
    }

    /// The work after a charge.
    #[allow(clippy::too_many_lines, reason = "one arm per continuation, each citing the reference")]
    fn after(&mut self, then: Then<'a>) -> Step<'a> {
        match then {
            Then::Done(v) => Step::Done(v),
            Then::Lookup { path, default, scope } => {
                let id = match &path {
                    PathRef::Static(_, id) => *id,
                    PathRef::Owned(r) => self.number(r),
                };
                self.lookup(path.get(), id, default, &scope)
            }
            Then::ParsePath { text, default, scope } => match VarRef::parse(&text) {
                Ok(r) => self.read(PathRef::Owned(r), default, scope),
                Err(r) => Step::Fail(JlvmError::domain(Site::Var, DomainReason::ComputedPath(r))),
            },
            Then::SegmentPath { segments, default, scope } => self.read_segments(&segments, default, &scope),
            Then::All { args, scope, then } => self.all(args, 0, Vec::new(), scope, then),
            Then::Operate { op, vs } => self.operate(op, vs),
            Then::OperateOn { op, array } => self.operate(op, array.into_items()),
            Then::SpreadArg { op, arg, scope } => Step::Eval(arg, scope, Kont::Spread { op }),
            Then::Cond { branches, otherwise, scope } => self.cond(branches, 0, otherwise, scope),
            Then::CondTest { branches, j, otherwise, scope } => match branches.get(j) {
                Some((c, _)) => Step::Eval(c, scope.clone(), Kont::CondTest { branches, j, otherwise, scope }),
                None => Step::Eval(otherwise, scope, Kont::Return),
            },
            Then::Logic { kind, args, scope } => Self::logic(kind, args, 0, scope),
            Then::Bind { node, body, scope } => Self::bind(node, body, 0, scope),
            Then::Collection { op, over, then } => {
                let scope = then.scope().clone();
                Step::Eval(over, scope, Kont::Collection { op, then })
            }
            Then::Proceed { then, vs } => self.proceed(then, vs),
            Then::IterRun { kind, vs, body, scope, i, acc, picked, n } => {
                let inner = self.element(&scope, &vs, i);
                Step::Eval(body, inner, Kont::IterBody { kind, vs, body, scope, i, acc, picked, n })
            }
            Then::QuorumRun { vs, body, scope, min, i, n } => {
                let inner = self.element(&scope, &vs, i);
                Step::Eval(body, inner, Kont::QuorumBody { vs, body, scope, min, i, n })
            }
            Then::FoldRun { vs, body, scope, i, acc } => {
                let inner = self.accumulating(&scope, &vs, i, acc);
                Step::Eval(body, inner, Kont::FoldBody { vs, body, scope, i })
            }
            Then::Accumulate { op, rest, i, acc } => self.combine(op, rest, i, &acc),
            Then::Extremum { op, rest, i, acc } => self.compare(op, rest, i, acc),
            Then::JoinPieces { vs } => match ops::joining(vs) {
                Ok(j) => {
                    let g = self.schedule.per_unit(Op::Join).times(j.separator_bytes());
                    Step::Charge(g, Then::JoinBuild { j })
                }
                Err(e) => Step::Fail(e),
            },
            Then::JoinBuild { j } => result(ops::joined(&j)),
            Then::Cat { vs } => result(ops::apply(Op::Cat, vs)),
            Then::LookupRun { op, vs, scope } => {
                let data = self.data;
                result(lookups(op, &vs, |key| *resolve(data, &scope, key_path(key)).0 == Value::Null))
            }
            Then::CryptoRun { op, vs } => result(crypto::apply(self.backend, op, &vs)),
        }
    }

    /// What a continuation does with a value.
    #[allow(clippy::too_many_lines, reason = "one arm per continuation, each citing the reference")]
    fn resume(&mut self, k: Kont<'a>, v: Value) -> Step<'a> {
        match k {
            Kont::Return => Step::Done(v),
            Kont::ReadAt { default, scope } => match v {
                // the path stays shared until its charge is paid
                Value::Text(ref t) => {
                    let g = self.schedule.path_text(&v);
                    Step::Charge(g, Then::ParsePath { text: t.clone(), default, scope })
                }
                // each segment's count is O(1) (text caches its UTF-16 length), and the segments are counted only as far
                // as the gas left can pay for
                Value::Array(ss) => {
                    let g = if ss.is_empty() {
                        self.read_cost(0)
                    } else {
                        let left = self.left();
                        let first = ss.items().first().map_or(0, path_segments);
                        ss.items()
                            .iter()
                            .try_fold(self.read_cost(0).plus(self.frame_cost(&scope, first)), |g, s| {
                                let next = g.plus(self.schedule.per_path_segment.times(path_segments(s)));
                                if next > left { Err(next) } else { Ok(next) }
                            })
                            .unwrap_or_else(|over| over)
                    };
                    Step::Charge(g, Then::SegmentPath { segments: ss, default, scope })
                }
                other => {
                    Step::Fail(JlvmError::expected(Site::Var, Role::Path, &[ValueKind::Text, ValueKind::Array], &other))
                }
            },
            Kont::All { args, i, mut acc, scope, then } => {
                acc.push(v);
                self.all(args, i.saturating_add(1), acc, scope, then)
            }
            // the elements are sized where they are, and taken out of the array only once that is paid
            Kont::Spread { op } => match v {
                // each element is an argument: it pays `element` first, so sizing a long spread is paid for
                Value::Array(a) => {
                    let per = self.schedule.element.times(u64::try_from(a.items().len()).unwrap_or(u64::MAX));
                    let left = self.left();
                    let g = if per > left {
                        per
                    } else {
                        per.plus(self.schedule.sized_within(
                            op,
                            a.items(),
                            Gas::new(left.value().saturating_sub(per.value())),
                        ))
                    };
                    Step::Charge(g, Then::OperateOn { op, array: a })
                }
                other => Step::Fail(JlvmError::expected(op, Role::Spread, &[ValueKind::Array], &other)),
            },
            Kont::CondTest { branches, j, otherwise, scope } => {
                if truthy(&v) {
                    match branches.get(j) {
                        Some((_, t)) => Step::Eval(t, scope, Kont::Return),
                        None => Step::Eval(otherwise, scope, Kont::Return),
                    }
                } else {
                    self.cond(branches, j.saturating_add(1), otherwise, scope)
                }
            }
            Kont::Logic { kind, args, i, scope } => {
                let decisive = if kind == Logical::And { !truthy(&v) } else { truthy(&v) };
                let last = i.saturating_add(1) == args.len();
                if decisive || (last && kind != Logical::Default) {
                    Step::Done(v)
                } else {
                    Self::logic(kind, args, i.saturating_add(1), scope)
                }
            }
            Kont::BindValue { node, body, name, i, outer } => {
                self.enter_binding(name, v);
                Self::bind(node, body, i.saturating_add(1), outer)
            }
            Kont::BindDone { node } => {
                self.leave_bindings(node.bindings.len());
                Step::Done(v)
            }
            Kont::Collection { op, then } => match v {
                Value::Array(a) => {
                    let vs: Elements = a;
                    let g = self.schedule.per_unit(op).times(len_u64(vs.len()));
                    Step::Charge(g, Then::Proceed { then, vs })
                }
                Value::Null => match dilf4s_core::value::Array::new(Vec::new()) {
                    Ok(empty) => self.proceed(then, empty),
                    Err(cause) => Step::Fail(JlvmError::limit(LimitReason::Canonical { at: op.into(), cause })),
                },
                other => Step::Fail(JlvmError::expected(op, Role::Argument, &[ValueKind::Array], &other)),
            },
            Kont::QuorumMin { vs, body, scope } => match values::integer(Op::Some, &v) {
                Ok(n) => {
                    let min = if num_traits::Signed::is_negative(n) {
                        0
                    } else {
                        num_traits::ToPrimitive::to_i64(n).map_or(i64::MAX.unsigned_abs(), i64::unsigned_abs)
                    };
                    self.quorum(vs, body, scope, min, 0, 0)
                }
                Err(e) => Step::Fail(e),
            },
            Kont::FoldInit { vs, body, scope } => self.fold(vs, body, scope, 0, v),
            Kont::IterBody { kind, vs, body, scope, i, mut acc, mut picked, n } => {
                self.leave_bindings(ELEMENT_BINDINGS);
                let t = truthy(&v);
                let next = i.saturating_add(1);
                match kind {
                    Iteration::Map => {
                        // the result weighs 1 plus its elements' weights: `n` keeps their sum, refused at the first excess
                        let held = n.saturating_add(v.weight());
                        if held.saturating_add(1) > values::MAX_WEIGHT {
                            return Step::Fail(values::over_weight(kind.op()));
                        }
                        acc.push(v);
                        self.iterate(kind, vs, body, scope, next, acc, picked, held)
                    }
                    Iteration::Filter => {
                        if t {
                            picked.push(i);
                        }
                        self.iterate(kind, vs, body, scope, next, acc, picked, n)
                    }
                    Iteration::All if !t => Step::Done(Value::Bool(false)),
                    Iteration::None if t => Step::Done(Value::Bool(false)),
                    Iteration::Find if t => Step::Done(vs.items().get(i).cloned().unwrap_or(Value::Null)),
                    Iteration::Count => {
                        let n = if t { n.saturating_add(1) } else { n };
                        self.iterate(kind, vs, body, scope, next, acc, picked, n)
                    }
                    Iteration::All | Iteration::None | Iteration::Find => {
                        self.iterate(kind, vs, body, scope, next, acc, picked, n)
                    }
                }
            }
            Kont::QuorumBody { vs, body, scope, min, i, n } => {
                self.leave_bindings(ELEMENT_BINDINGS);
                let n = if truthy(&v) { n.saturating_add(1) } else { n };
                self.quorum(vs, body, scope, min, i.saturating_add(1), n)
            }
            Kont::FoldBody { vs, body, scope, i } => {
                self.leave_bindings(ACCUMULATING_BINDINGS);
                self.fold(vs, body, scope, i.saturating_add(1), v)
            }
        }
    }

    // ---- variables

    /// The access, and each segment.
    fn read_cost(&self, segments: u64) -> Gas {
        self.schedule.var_access.plus(self.schedule.per_path_segment.times(segments))
    }

    /// A plain path inside callbacks may consult every enclosing frame, and each compares its first key with the
    /// frame's element: O(the key's length) where keys share a prefix. So each frame pays the first segment's count. A
    /// frame whose element is a map is searched for that key as `get` searches: `get`'s search rates per level of each
    /// such map, with the first segment's count bounding the key's blocks (`Machine.scala` `frameCost`). A path with no
    /// first key (a binding, or the empty path) searches no frame.
    fn frame_cost(&self, scope: &Scope, first_segment: u64) -> Gas {
        self.frame_cost_searching(scope, first_segment, first_segment > 0)
    }

    /// [`Machine::frame_cost`], searching the map frames only when `searches`: a `missing` key of `""` is the empty path.
    fn frame_cost_searching(&self, scope: &Scope, first_segment: u64, searches: bool) -> Gas {
        let map_search = self.schedule.cost(Op::Get).search.filter(|_| searches).map_or(Gas::ZERO, |s| {
            Gas::new(s.per_level).plus(Gas::new(s.per_block).times(first_segment)).times(scope.frame_levels)
        });
        self.schedule.per_path_segment.times(scope.frame_count).times(first_segment).plus(map_search)
    }

    /// A static read: its segments were counted at compilation, the first one apart for the frames a non-empty plain
    /// path may search (`Machine.scala:249-257`).
    fn read_static(
        &self,
        r: &'a VarRef,
        default: Option<&'a Value>,
        segments: Segments,
        name: Option<NameId>,
        scope: Scope,
    ) -> Step<'a> {
        let g = self.read_cost(segments.all).plus(self.frame_cost(&scope, segments.first));
        Step::Charge(g, Then::Lookup { path: PathRef::Static(r, name), default, scope })
    }

    /// Charges for the access, each segment and each frame searched, then reads (`Machine.scala:249-257`).
    fn read(&self, path: PathRef<'a>, default: Option<&'a Value>, scope: Scope) -> Step<'a> {
        let count = |p: &[String]| p.iter().fold(0u64, |n, s| n.saturating_add(segment_count(s)));
        let g = match path.get() {
            VarRef::Data(p) => {
                let first = p.first().map_or(0, |s| segment_count(s));
                self.read_cost(count(p)).plus(self.frame_cost(&scope, first))
            }
            VarRef::Bound(n, p) => self.read_cost(segment_count(n).saturating_add(count(p))),
        };
        Step::Charge(g, Then::Lookup { path, default, scope })
    }

    /// Reads a path already paid for (`Machine.scala:260-272`); a `$name` by its number, if the program binds the name.
    fn lookup(&self, r: &VarRef, id: Option<NameId>, default: Option<&'a Value>, scope: &Scope) -> Step<'a> {
        match r {
            VarRef::Data(path) => {
                let (v, ambiguous) = resolve(self.data, scope, written(path));
                noted(or_default(v, default), ambiguous.then(|| r.render()))
            }
            VarRef::Bound(name, path) => match self.binding(id, name) {
                Some(v) => Step::Done(or_default(walk(Some(v), written(path)), default)),
                None => match default {
                    Some(d) => Step::Done(d.clone()),
                    None => Step::Fail(JlvmError::malformed(MalformedReason::UnboundBinding(Preview::of(name)))),
                },
            },
        }
    }

    /// Reads a computed array path already paid for (`Machine.scala` `readData`): every value must be a segment, the
    /// first that is not refused before anything is looked up.
    fn read_segments(&self, segments: &Array, default: Option<&'a Value>, scope: &Scope) -> Step<'a> {
        match ComputedPath::checked(segments.items()) {
            Ok(path) => match resolve(self.data, scope, path.segments()) {
                (v, false) => Step::Done(or_default(v, default)),
                (v, true) => noted(or_default(v, default), Some(path.rendered())),
            },
            Err(e) => Step::Fail(e),
        }
    }

    /// The number of a computed path's `$name`, its read paid for. A callback's name has its own; any other is looked
    /// up only while a `let` binds a name, as otherwise the host's bindings are all there are for it.
    fn number(&self, r: &VarRef) -> Option<NameId> {
        match r {
            VarRef::Bound(name, _) => match Names::callback(name) {
                Some(id) => Some(id),
                None if self.let_names_bound > 0 => self.names.let_name(name),
                None => None,
            },
            VarRef::Data(_) => None,
        }
    }

    /// The value `$name` reads: the innermost binding of a `let` or a callback, else the host's.
    fn binding(&self, id: Option<NameId>, name: &str) -> Option<&Value> {
        match id.and_then(|id| self.innermost.get(id.position()).copied().flatten()) {
            Some(at) => self.bound.get(at).map(|b| &b.value),
            None => self.env.get(name),
        }
    }

    /// Binds the name numbered `name` to `value`, innermost, shadowing its binding until then. A name's place in
    /// `innermost` is made the first time it is bound, so a `let` that never runs costs nothing.
    fn enter_binding(&mut self, name: NameId, value: Value) {
        let at = self.bound.len();
        let position = name.position();
        if self.innermost.len() <= position {
            self.innermost.resize(position.saturating_add(1), None);
        }
        let shadows = self.innermost.get_mut(position).and_then(|innermost| innermost.replace(at));
        if !name.is_callback_name() {
            self.let_names_bound = self.let_names_bound.saturating_add(1);
        }
        self.bound.push(Binding { value, name, shadows });
    }

    /// Ends the innermost `n` bindings, innermost first: each name's binding is the one they shadowed again.
    fn leave_bindings(&mut self, n: usize) {
        for _ in 0..n {
            if let Some(b) = self.bound.pop() {
                if !b.name.is_callback_name() {
                    self.let_names_bound = self.let_names_bound.saturating_sub(1);
                }
                if let Some(innermost) = self.innermost.get_mut(b.name.position()) {
                    *innermost = b.shadows;
                }
            }
        }
    }

    // ---- strict operations

    /// `Machine.scala:105-109`: evaluates the arguments from `i` on, then continues with all their values.
    fn all(&self, args: Args<'a>, i: usize, acc: Vec<Value>, scope: Scope, then: AllThen<'a>) -> Step<'a> {
        match args.get(i) {
            Some(n) => Step::Eval(n, scope.clone(), Kont::All { args, i, acc, scope, then }),
            None => self.all_done(then, acc, scope),
        }
    }

    fn all_done(&self, then: AllThen<'a>, vs: Vec<Value>, scope: Scope) -> Step<'a> {
        match then {
            AllThen::Array => result(values::array(Construct::ArrayLiteral, vs)),
            AllThen::Object(shape) => result(
                shape
                    .map(&vs)
                    .map_err(|cause| JlvmError::limit(LimitReason::Canonical { at: Construct::ObjectLiteral, cause }))
                    .and_then(|m| values::bounded(Construct::ObjectLiteral, Value::Map(m))),
            ),
            AllThen::Strict(op) => Step::Charge(self.sized(op, &vs), Then::Operate { op, vs }),
            // each key is a path parsed at run time, and searches every enclosing frame: both paid before resolving
            AllThen::Lookup(op) => {
                // each key's charge is O(1), and the keys are priced only as far as the gas left can pay for
                let keys = lookup_paths(op, &vs);
                let left = self.left();
                // a key's whole text bounds its first segment, which every frame compares: priced without parsing it
                let g = keys
                    .iter()
                    .try_fold(self.sized(op, &vs), |g, k| {
                        // a key of "" is the empty path, which searches no frame
                        let searches = !matches!(k, Value::Text(t) if t.as_str().is_empty());
                        let next = g.plus(self.schedule.path_text(k)).plus(self.frame_cost_searching(
                            &scope,
                            path_segments(k),
                            searches,
                        ));
                        if next > left { Err(next) } else { Ok(next) }
                    })
                    .unwrap_or_else(|over| over);
                Step::Charge(g, Then::LookupRun { op, vs, scope })
            }
            AllThen::Crypto(op) => Step::Charge(self.sized(op, &vs), Then::CryptoRun { op, vs }),
        }
    }

    /// An operation after its size charge (`Machine.scala:292-312`): `+` and `*` fold in charged steps; `cat` and
    /// `join` pay for rendering numbers before they render them, and `join` for its separators before building.
    fn operate(&self, op: Op, vs: Vec<Value>) -> Step<'a> {
        match op {
            Op::Add | Op::Mul => match ops::operands(op, &vs) {
                Ok(rs) => {
                    let mut it = rs.into_iter();
                    match it.next() {
                        Some(first) => self.accumulate(op, it.collect(), 0, first),
                        None => Step::Done(ops::identity(op)),
                    }
                }
                Err(e) => Step::Fail(e),
            },
            Op::Min | Op::Max => match ops::operands(op, &vs) {
                Ok(rs) => {
                    let mut it = rs.into_iter().zip(vs);
                    match it.next() {
                        Some(first) => self.extremum(op, it.collect(), 0, first),
                        // no operand: refused as the operation refuses it
                        None => result(ops::apply(op, Vec::new())),
                    }
                }
                Err(e) => Step::Fail(e),
            },
            Op::Join => {
                let g = self.schedule.rendered(ops::rendered(op, &vs));
                Step::Charge(g, Then::JoinPieces { vs })
            }
            Op::Cat => {
                let g = self.schedule.rendered(ops::rendered(op, &vs));
                Step::Charge(g, Then::Cat { vs })
            }
            _ => result(ops::apply(op, vs)),
        }
    }

    /// `+` or `*`, left to right (`Machine.scala:322-327`): each step after the first pays the size charge of its
    /// accumulator before it runs.
    fn accumulate(&self, op: Op, rest: Vec<Ratio>, i: usize, acc: Ratio) -> Step<'a> {
        if i >= rest.len() {
            result(values::num(op, &acc))
        } else if i == 0 {
            self.combine(op, rest, i, &acc)
        } else {
            // the accumulator was checked against the number bound when it was made, so this is its value
            match values::num(op, &acc) {
                Ok(a) => Step::Charge(self.sized(op, core::slice::from_ref(&a)), Then::Accumulate { op, rest, i, acc }),
                Err(e) => Step::Fail(e),
            }
        }
    }

    fn combine(&self, op: Op, rest: Vec<Ratio>, i: usize, acc: &Ratio) -> Step<'a> {
        let Some(x) = rest.get(i) else {
            return result(values::num(op, acc));
        };
        match ops::combine(op, acc, x) {
            Ok(r) => self.accumulate(op, rest, i.saturating_add(1), r),
            Err(e) => Step::Fail(e),
        }
    }

    /// `min` or `max`, left to right, keeping the first of equal operands (`Machine.scala` `extremum`): each comparison
    /// after the first pays [`GasSchedule::compared`] on the accumulator before it runs.
    fn extremum(&self, op: Op, rest: Vec<(Ratio, Value)>, i: usize, acc: (Ratio, Value)) -> Step<'a> {
        if i >= rest.len() {
            Step::Done(acc.1)
        } else if i == 0 {
            self.compare(op, rest, i, acc)
        } else {
            Step::Charge(self.schedule.compared(op, &acc.1), Then::Extremum { op, rest, i, acc })
        }
    }

    fn compare(&self, op: Op, rest: Vec<(Ratio, Value)>, i: usize, acc: (Ratio, Value)) -> Step<'a> {
        let Some(x) = rest.get(i) else {
            return Step::Done(acc.1);
        };
        let keep = if op == Op::Min { acc.0.cmp(&x.0).is_le() } else { acc.0.cmp(&x.0).is_ge() };
        let next = if keep { acc } else { x.clone() };
        self.extremum(op, rest, i.saturating_add(1), next)
    }

    // ---- lazy forms

    /// Each condition tested is charged one element (`Machine.scala:332-337`).
    fn cond(&self, branches: &'a [(Node, Node)], j: usize, otherwise: &'a Node, scope: Scope) -> Step<'a> {
        if j < branches.len() {
            Step::Charge(self.schedule.element, Then::CondTest { branches, j, otherwise, scope })
        } else {
            Step::Eval(otherwise, scope, Kont::Return)
        }
    }

    /// `and` stops at the first falsy value, `or` and `default` at the first truthy one (`Machine.scala:340-359`).
    fn logic(kind: Logical, args: &'a [Node], i: usize, scope: Scope) -> Step<'a> {
        match args.get(i) {
            None => Step::Done(match kind {
                Logical::And => Value::Bool(true),
                Logical::Or => Value::Bool(false),
                Logical::Default => Value::Null,
            }),
            Some(n) => Step::Eval(n, scope.clone(), Kont::Logic { kind, args, i, scope }),
        }
    }

    /// Binding `i`, seeing the ones before it; then the body, seeing all (`Machine.scala:361-365`). Each binding is
    /// bound once its value is ([`Kont::BindValue`]), so the frames are the only scope the node is given.
    fn bind(node: &'a node::Bindings, body: &'a Node, i: usize, outer: Scope) -> Step<'a> {
        match node.bindings.get(i) {
            Some((name, x)) => Step::Eval(x, outer.clone(), Kont::BindValue { node, body, name: *name, i, outer }),
            None => Step::Eval(body, outer, Kont::BindDone { node }),
        }
    }

    // ---- callbacks

    /// The callback form, once its collection is evaluated and paid for.
    fn proceed(&self, then: CollThen<'a>, vs: Elements) -> Step<'a> {
        match then {
            CollThen::Each { kind, body, scope } => self.iterate(kind, vs, body, scope, 0, Vec::new(), Vec::new(), 0),
            CollThen::Quorum { body, min, scope } => match min {
                None => self.quorum(vs, body, scope, 1, 0, 0),
                Some(m) => Step::Eval(m, scope.clone(), Kont::QuorumMin { vs, body, scope }),
            },
            CollThen::Fold { body, init, scope } => match init {
                None => match vs.items().first().cloned() {
                    None => Step::Done(Value::Null),
                    Some(first) => self.fold(vs, body, scope, 1, first),
                },
                Some(x) => Step::Eval(x, scope.clone(), Kont::FoldInit { vs, body, scope }),
            },
        }
    }

    #[allow(clippy::too_many_arguments, reason = "the reference's `go(i, acc, n)` over the callback's context")]
    fn iterate(
        &self,
        kind: Iteration,
        vs: Elements,
        body: &'a Node,
        scope: Scope,
        i: usize,
        acc: Vec<Value>,
        picked: Vec<usize>,
        n: u64,
    ) -> Step<'a> {
        if i < vs.len() {
            return Step::Charge(
                self.schedule.callback_run,
                Then::IterRun { kind, vs, body, scope, i, acc, picked, n },
            );
        }
        match kind {
            Iteration::Map => result(values::array(kind.op(), acc)),
            Iteration::Filter => {
                let mut keep = picked.into_iter().peekable();
                let kept = vs
                    .items()
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| keep.next_if_eq(j).is_some())
                    .map(|(_, v)| v.clone())
                    .collect();
                result(values::array(kind.op(), kept))
            }
            Iteration::All => Step::Done(Value::Bool(!vs.is_empty())),
            Iteration::None => Step::Done(Value::Bool(true)),
            Iteration::Find => Step::Done(Value::Null),
            Iteration::Count => Step::Done(values::count(n)),
        }
    }

    /// Stops as soon as `min` elements satisfy the body (`Machine.scala:421-428`).
    fn quorum(&self, vs: Elements, body: &'a Node, scope: Scope, min: u64, i: usize, n: u64) -> Step<'a> {
        if n >= min {
            Step::Done(Value::Bool(true))
        } else if i >= vs.len() {
            Step::Done(Value::Bool(false))
        } else {
            Step::Charge(self.schedule.callback_run, Then::QuorumRun { vs, body, scope, min, i, n })
        }
    }

    /// `Machine.scala:433-439`
    fn fold(&self, vs: Elements, body: &'a Node, scope: Scope, i: usize, acc: Value) -> Step<'a> {
        if i < vs.len() {
            Step::Charge(self.schedule.callback_run, Then::FoldRun { vs, body, scope, i, acc })
        } else {
            Step::Done(acc)
        }
    }
}

/// How many bindings a run of a callback body makes: `$current` and `$index`; in `reduce` also `$accumulator`.
const ELEMENT_BINDINGS: usize = 2;
const ACCUMULATING_BINDINGS: usize = 3;

impl Machine<'_> {
    /// The element is bound as `$current` and is the innermost frame for plain paths (`Machine.scala:382-383`), until
    /// the run of the body ends ([`ELEMENT_BINDINGS`]).
    fn element(&mut self, scope: &Scope, vs: &Elements, i: usize) -> Scope {
        let current = vs.items().get(i).cloned().unwrap_or(Value::Null);
        self.enter_binding(NameId::CURRENT, current.clone());
        self.enter_binding(NameId::INDEX, values::count(len_u64(i)));
        scope.enter(Frame::Element(current))
    }

    /// `Machine.scala:430-431`, until the run of the body ends ([`ACCUMULATING_BINDINGS`]).
    fn accumulating(&mut self, scope: &Scope, vs: &Elements, i: usize, acc: Value) -> Scope {
        let current = vs.items().get(i).cloned().unwrap_or(Value::Null);
        self.enter_binding(NameId::CURRENT, current.clone());
        self.enter_binding(NameId::INDEX, values::count(len_u64(i)));
        self.enter_binding(NameId::ACCUMULATOR, acc.clone());
        scope.enter(Frame::Accumulating(current, acc))
    }
}

/// A read's value, or its default when it reads null.
fn or_default(v: &Value, default: Option<&Value>) -> Value {
    if *v == Value::Null { default.cloned().unwrap_or(Value::Null) } else { v.clone() }
}

/// A plain path's value, noting the path (as `var` writes it) when a frame and the data, or two frames, bind its first
/// key.
fn noted<'a>(value: Value, ambiguous: Option<String>) -> Step<'a> {
    match ambiguous {
        Some(path) => Step::Note(Warning::AmbiguousPath { path: Preview::of(&path) }, value),
        None => Step::Done(value),
    }
}

/// The segments of a lookup's key, a path written as text: `""` is the empty path.
fn key_path(key: &str) -> impl Iterator<Item = Segment<'_>> {
    (!key.is_empty()).then(|| key.split('.').map(Segment::Text)).into_iter().flatten()
}

// ---- lookups (Lookups.scala)

/// The values a lookup reads as paths, unchecked: what its charge is computed from, before any is parsed.
fn lookup_paths(op: Op, args: &[Value]) -> &[Value] {
    match (op, args) {
        (Op::Missing, [Value::Array(ks)]) | (Op::MissingSome, [_, Value::Array(ks)]) => ks.items(),
        (Op::Missing, ks) => ks,
        _ => &[],
    }
}

/// `missing` and `missing_some`: which data paths are absent, as `absent` says of each key.
fn lookups(op: Op, args: &[Value], absent: impl Fn(&str) -> bool) -> Result<Value, JlvmError> {
    // every key's kind before any is read, and the keys shared, not copied
    fn keys(op: Op, ks: &[Value]) -> Result<Vec<&Text>, JlvmError> {
        let list = match ks {
            [Value::Array(inner)] => inner.items(),
            other => other,
        };
        list.iter()
            .map(|k| match k {
                Value::Text(t) => Ok(t),
                other => Err(JlvmError::expected(op, Role::Key, &[ValueKind::Text], other)),
            })
            .collect()
    }
    let missing = |ks: Vec<&Text>| -> Vec<Value> {
        ks.into_iter().filter(|k| absent(k.as_str())).map(|k| Value::Text(k.clone())).collect()
    };
    match op {
        Op::Missing => values::array(op, missing(keys(op, args)?)),
        Op::MissingSome => match args {
            [min, ks @ Value::Array(_)] => {
                let n = values::integer(op, min)?.clone();
                let all = keys(op, core::slice::from_ref(ks))?;
                let total = len_u64(all.len());
                let gone = missing(all);
                let present = total.saturating_sub(len_u64(gone.len()));
                if dilf4s_core::BigInt::from(present) >= n {
                    values::array(op, Vec::new())
                } else {
                    values::array(op, gone)
                }
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(2), args.len())),
        },
        other => {
            Err(JlvmError::malformed(MalformedReason::UnsupportedOperation { op: other, form: OperationForm::Lookup }))
        }
    }
}
