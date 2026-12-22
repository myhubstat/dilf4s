//! The checked form of a program (`Node.scala`). Every special form's shape (`if`, `let`, the callbacks) is validated
//! once, by [`compile`], so evaluation never meets a malformed form; what remains are value errors.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use dilf4s_core::value::{MapShape, Text};
use dilf4s_core::{Preview, Value};

use crate::ast::{Expr, Program, VarRef};
use crate::error::{ArgumentCount, JlvmError, MalformedReason as M, Raise, ValueKind, kind_of};
use crate::op::{Op, OpClass};
use crate::values::segment_count;

/// `and`, `or`, `default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Logical {
    And,
    Or,
    Default,
}

impl Logical {
    pub(crate) const fn op(self) -> Op {
        match self {
            Self::And => Op::And,
            Self::Or => Op::Or,
            Self::Default => Op::Default,
        }
    }
}

/// `map`, `filter`, `all`, `none`, `find`, and `count` with a callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Iteration {
    Map,
    Filter,
    All,
    None,
    Find,
    Count,
}

impl Iteration {
    pub(crate) const fn op(self) -> Op {
        match self {
            Self::Map => Op::Map,
            Self::Filter => Op::Filter,
            Self::All => Op::All,
            Self::None => Op::None,
            Self::Find => Op::Find,
            Self::Count => Op::Count,
        }
    }
}

/// A `let`'s bindings, in evaluation order: each name's number ([`Names`]) and its expression.
#[derive(Debug)]
#[allow(clippy::struct_field_names, reason = "a let's bindings are its `bindings`")]
pub(crate) struct Bindings {
    pub(crate) bindings: Vec<(NameId, Node)>,
    /// The names' segment counts, summed once: what each evaluation charges per insertion.
    pub(crate) name_segments: u64,
}

/// A name's number among the names a program binds ([`Names`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NameId(usize);

impl NameId {
    /// `$current`, which every callback binds.
    pub(crate) const CURRENT: Self = Self(0);
    /// `$index`, which every callback binds.
    pub(crate) const INDEX: Self = Self(1);
    /// `$accumulator`, which `reduce` binds.
    pub(crate) const ACCUMULATOR: Self = Self(2);

    /// The number, as a position in a table of every name.
    pub(crate) const fn position(self) -> usize {
        self.0
    }

    /// Whether it is a callback's name, which a `let` may bind too; every other name only a `let` binds.
    pub(crate) const fn is_callback_name(self) -> bool {
        self.0 < CALLBACK_NAMES
    }
}

/// The names a program binds, the callbacks' (`current`, `index`, `accumulator`) and every `let`'s, each numbered once.
/// A `$name` and each binding of that name meet at one number, so evaluation finds a name's innermost binding in one
/// step whatever the nesting, as the reference reads its one map of bindings (`Machine.scala` `Scope`). Names are
/// chosen by the program, so they are kept sorted, never hashed.
#[derive(Debug, Default)]
pub(crate) struct Names {
    /// The `let` names, numbered from [`CALLBACK_NAMES`] on.
    lets: BTreeMap<String, NameId>,
}

/// How many names every program can bind: the callbacks', numbered first.
const CALLBACK_NAMES: usize = 3;

impl Names {
    /// The number of `name`, numbering it if it has none.
    fn number(&mut self, name: &str) -> NameId {
        self.find(name).unwrap_or_else(|| {
            let id = NameId(self.len());
            self.lets.insert(String::from(name), id);
            id
        })
    }

    /// The number of `name`, if the program binds it.
    pub(crate) fn find(&self, name: &str) -> Option<NameId> {
        Self::callback(name).or_else(|| self.let_name(name))
    }

    /// The number of a callback's name, the same in every program.
    pub(crate) fn callback(name: &str) -> Option<NameId> {
        match name {
            "current" => Some(NameId::CURRENT),
            "index" => Some(NameId::INDEX),
            "accumulator" => Some(NameId::ACCUMULATOR),
            _ => None,
        }
    }

    /// The number of a name only a `let` binds, if a `let` of the program binds it.
    pub(crate) fn let_name(&self, name: &str) -> Option<NameId> {
        self.lets.get(name).copied()
    }

    /// How many names there are: every number is below it.
    fn len(&self) -> usize {
        CALLBACK_NAMES.saturating_add(self.lets.len())
    }
}

/// A static path's segment counts, for pricing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Segments {
    /// Every segment's count.
    pub(crate) all: u64,
    /// A data path's first segment's count, which every enclosing frame pays to compare; 0 for a binding.
    pub(crate) first: u64,
}

/// A node of the checked program.
#[derive(Debug)]
pub(crate) enum Node {
    Const(Value),
    /// A static path, with its segment counts (each segment once, and once more per 32 UTF-16 units; a `$name` counts
    /// as a segment), computed here once: a read never rescans its path to price it. A `$name`'s number, when the
    /// program binds the name ([`Names`]); without one, only the host can bind it. The default is boxed, so a node is
    /// no larger for the number.
    Read(VarRef, Option<Box<Value>>, Segments, Option<NameId>),
    /// `var` with a computed path.
    ReadAt(Box<Node>, Option<Value>),
    ArrayOf(Vec<Node>),
    /// Field values in code-point order of their keys (the evaluation order), and the keys' shape: checked once,
    /// here, so every evaluation builds its map from the same shared keys in O(n), without copying, comparing or
    /// rescanning a key (`Values.textKeyed`).
    ObjectOf(MapShape, Vec<Node>),
    /// An operation on evaluated arguments.
    Strict(Op, Vec<Node>),
    /// A variadic strict operation on the elements of one array value.
    Spread(Op, Box<Node>),
    /// The first branch whose condition is truthy, else `otherwise`.
    Cond(Vec<(Node, Node)>, Box<Node>),
    Logic(Logical, Vec<Node>),
    Bind(Bindings, Box<Node>),
    Each(Iteration, Box<Node>, Box<Node>),
    /// `some`, with an optional quorum.
    Quorum(Box<Node>, Box<Node>, Option<Box<Node>>),
    /// `reduce`, with an optional initial accumulator.
    Fold(Box<Node>, Box<Node>, Option<Box<Node>>),
    /// `missing`, `missing_some`.
    Lookup(Op, Vec<Node>),
    Crypto(Op, Vec<Node>),
}

/// Names a `let` may bind: non-empty, without `.` or a leading `$`.
fn bindable(name: &str) -> bool {
    !name.is_empty() && !name.contains('.') && !name.starts_with('$')
}

/// The `let` names in scope, counted, so an inner `let` that rebinds a name leaves the outer one in scope when it ends;
/// and every name bound so far, numbered ([`Names`]). Sorted, never hashed.
#[derive(Default)]
struct Lets<'e> {
    names: BTreeMap<&'e str, usize>,
    numbered: Names,
}

impl<'e> Lets<'e> {
    fn contains(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    fn add(&mut self, name: &'e str) {
        let n = self.names.entry(name).or_insert(0);
        *n = n.saturating_add(1);
    }

    fn remove(&mut self, name: &'e str) {
        if let Some(n) = self.names.get_mut(name) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.names.remove(name);
            }
        }
    }
}

/// A program checked for evaluation: its root, and the names it binds.
#[derive(Debug)]
pub(crate) struct Checked {
    pub(crate) root: Node,
    pub(crate) names: Names,
}

/// Compiles a program. Recursion is bounded: the program's depth is bounded by [`crate::ast::MAX_DEPTH`] and its size
/// by [`crate::ast::MAX_SIZE`], and the work is linear in the size (the `let` scope is one counted set, updated in
/// place).
pub(crate) fn compile(program: &Program) -> Result<Checked, JlvmError> {
    let mut lets = Lets::default();
    let root = node(&program.expr, &mut lets)?;
    Ok(Checked { root, names: lets.numbered })
}

fn malformed<A>(reason: M) -> Result<A, JlvmError> {
    Err(JlvmError::malformed(reason))
}

fn form_arguments<A>(op: Op, expected: ArgumentCount, actual: usize) -> Result<A, JlvmError> {
    malformed(M::FormArguments { op, expected, actual })
}

fn node<'e>(e: &'e Expr, lets: &mut Lets<'e>) -> Result<Node, JlvmError> {
    match e {
        Expr::Lit(v) => Ok(Node::Const(v.clone())),
        Expr::Var(r @ VarRef::Data(path), _) if path.first().is_some_and(|h| lets.contains(h)) => {
            let name = Preview::of(path.first().map_or("", String::as_str));
            malformed(M::BindingShadow { path: Preview::of(&r.render()), name })
        }
        Expr::Var(r, d) => {
            let count = |p: &[String]| p.iter().fold(0u64, |n, s| n.saturating_add(segment_count(s)));
            let (segments, name) = match r {
                VarRef::Data(p) => (Segments { all: count(p), first: p.first().map_or(0, |s| segment_count(s)) }, None),
                // a `let` around this read has numbered its names already: a name not numbered yet is no binding here
                VarRef::Bound(n, p) => {
                    (Segments { all: segment_count(n).saturating_add(count(p)), first: 0 }, lets.numbered.find(n))
                }
            };
            Ok(Node::Read(r.clone(), d.clone().map(Box::new), segments, name))
        }
        Expr::VarAt(p, d) => node(p, lets).map(|p| Node::ReadAt(Box::new(p), d.clone())),
        Expr::Spread(op, a) => {
            let not_array = |actual: ValueKind| malformed(M::SpreadKind { op: *op, actual });
            match node(a, lets)? {
                n @ Node::Const(Value::Array(_)) => Ok(Node::Spread(*op, Box::new(n))),
                Node::Const(v) => not_array(kind_of(&v)),
                Node::ObjectOf(..) => not_array(ValueKind::Map),
                n => Ok(Node::Spread(*op, Box::new(n))),
            }
        }
        Expr::Arr(items) => nodes(items, lets).map(Node::ArrayOf),
        Expr::Obj(fields) => {
            fields.iter().map(|(_, x)| node(x, lets)).collect::<Result<Vec<_>, _>>().and_then(|nodes| {
                MapShape::new(fields.iter().map(|(k, _)| Text::from(k.as_str())).collect())
                    .map(|shape| Node::ObjectOf(shape, nodes))
                    .map_err(|e| JlvmError::malformed(M::ObjectKey(e)))
            })
        }
        Expr::Apply(op, args) => apply(*op, args, lets),
    }
}

fn nodes<'e>(es: &'e [Expr], lets: &mut Lets<'e>) -> Result<Vec<Node>, JlvmError> {
    es.iter().map(|e| node(e, lets)).collect()
}

fn boxed<'e>(e: &'e Expr, lets: &mut Lets<'e>) -> Result<Box<Node>, JlvmError> {
    node(e, lets).map(Box::new)
}

fn apply<'e>(op: Op, args: &'e [Expr], lets: &mut Lets<'e>) -> Result<Node, JlvmError> {
    let each = |kind: Iteration, lets: &mut Lets<'e>| match args {
        [over, body] => Ok(Node::Each(kind, boxed(over, lets)?, boxed(body, lets)?)),
        _ => form_arguments(op, ArgumentCount::Exactly(2), args.len()),
    };
    match op {
        Op::If => {
            let ns = nodes(args, lets)?;
            let n = ns.len();
            let mut it = ns.into_iter();
            let pairs = |count: usize, it: &mut alloc::vec::IntoIter<Node>| {
                let mut out = Vec::with_capacity(count);
                while let (Some(c), Some(t)) = (it.next(), it.next()) {
                    out.push((c, t));
                }
                out
            };
            if n >= 2 && n % 2 == 0 {
                Ok(Node::Cond(pairs(n / 2, &mut it), Box::new(Node::Const(Value::Null))))
            } else if n >= 3 {
                let otherwise = it.next_back().unwrap_or(Node::Const(Value::Null));
                Ok(Node::Cond(pairs(n / 2, &mut it), Box::new(otherwise)))
            } else {
                form_arguments(op, ArgumentCount::AtLeast(2), n)
            }
        }
        Op::And => nodes(args, lets).map(|ns| Node::Logic(Logical::And, ns)),
        Op::Or => nodes(args, lets).map(|ns| Node::Logic(Logical::Or, ns)),
        Op::Default => nodes(args, lets).map(|ns| Node::Logic(Logical::Default, ns)),
        Op::Let => let_form(args, lets),
        Op::Map => each(Iteration::Map, lets),
        Op::Filter => each(Iteration::Filter, lets),
        Op::All => each(Iteration::All, lets),
        Op::None => each(Iteration::None, lets),
        Op::Find => each(Iteration::Find, lets),
        Op::Count if args.len() == 2 => each(Iteration::Count, lets),
        Op::Some => match args {
            [over, body] => Ok(Node::Quorum(boxed(over, lets)?, boxed(body, lets)?, None)),
            [over, body, min] => Ok(Node::Quorum(boxed(over, lets)?, boxed(body, lets)?, Some(boxed(min, lets)?))),
            _ => form_arguments(op, ArgumentCount::Between(2, 3), args.len()),
        },
        Op::Reduce => match args {
            [over, body] => Ok(Node::Fold(boxed(over, lets)?, boxed(body, lets)?, None)),
            [over, body, init] => Ok(Node::Fold(boxed(over, lets)?, boxed(body, lets)?, Some(boxed(init, lets)?))),
            _ => form_arguments(op, ArgumentCount::Between(2, 3), args.len()),
        },
        Op::Missing | Op::MissingSome => nodes(args, lets).map(|ns| Node::Lookup(op, ns)),
        _ if op.is_strict() => nodes(args, lets).map(|ns| Node::Strict(op, ns)),
        _ => nodes(args, lets).map(|ns| Node::Crypto(op, ns)),
    }
}

/// `[[[name, expr], ...], body]`, or `[{name: expr, ...}, body]` with bindings in code-point order of the names. The
/// arguments' shape is checked first, then each binding in order, its shape and then its name (jlvm.md section 4.2).
fn let_form<'e>(args: &'e [Expr], lets: &mut Lets<'e>) -> Result<Node, JlvmError> {
    let [first, body] = args else {
        return malformed(M::BindingsShape);
    };
    let name = |n: &'e str| {
        if bindable(n) { Ok(n) } else { malformed(M::BindingName(Preview::of(n))) }
    };
    let bindings: Result<Vec<(&'e str, &'e Expr)>, JlvmError> = match first {
        Expr::Arr(pairs) => pairs
            .iter()
            .map(|pair| match pair {
                Expr::Arr(nx) => match nx.as_slice() {
                    [Expr::Lit(Value::Text(n)), x] => name(n).map(|n| (n, x)),
                    _ => malformed(M::BindingShape),
                },
                _ => malformed(M::BindingShape),
            })
            .collect(),
        // an object's fields are already in code-point order of their keys
        Expr::Obj(fields) => fields.iter().map(|(n, x)| name(n).map(|n| (n, x))).collect(),
        _ => malformed(M::BindingsShape),
    };
    let bs = bindings?;
    let mut names: Vec<&str> = bs.iter().map(|(n, _)| *n).collect();
    names.sort_unstable();
    if names.windows(2).any(|w| matches!(w, [a, b] if a.cmp(b) == Ordering::Equal)) {
        return malformed(M::DuplicateBinding);
    }
    // each binding sees the ones before it, and the body sees all of them: one pass, carrying the scope forward. A
    // name is numbered once its expression compiles, before anything in its scope does
    let mut compiled: Vec<(NameId, Node)> = Vec::with_capacity(bs.len());
    let mut added: Vec<&'e str> = Vec::with_capacity(bs.len());
    let mut outcome = Ok(());
    for (n, x) in bs {
        match node(x, lets) {
            Ok(c) => {
                compiled.push((lets.numbered.number(n), c));
                lets.add(n);
                added.push(n);
            }
            Err(e) => {
                outcome = Err(e);
                break;
            }
        }
    }
    let result = outcome.and_then(|()| node(body, lets));
    for n in &added {
        lets.remove(n);
    }
    result.map(|b| {
        let name_segments = added.iter().fold(0u64, |n, name| n.saturating_add(segment_count(name)));
        Node::Bind(Bindings { bindings: compiled, name_segments }, Box::new(b))
    })
}
