//! Models that hold themselves are cloned, compared and dropped with stacks of their own, and formatted 16 levels deep
//! (conformance.md section 4): a model a caller nests 20,000 deep, through each place a field can hold one, on a thread
//! of a normal stack.

#![allow(clippy::expect_used, reason = "tests fail by panicking")]

extern crate alloc;

use alloc::collections::BTreeMap;

use dilf4s_core::codec::Model;
use dilf4s_fixtures::generated::fixture_tree::{Bare, Branch, Mark, Maybe, Node, Tree};

const DEEP: u64 = 20_000;

/// `f` on a thread of a normal stack (1 MiB), where a walk on the native stack would overflow.
fn on_a_normal_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(1 << 20).spawn(f).expect("spawns").join().expect("runs to its end");
}

fn node(label: &str, weight: u64) -> Node {
    holding(label, weight, None, Vec::new(), BTreeMap::new())
}

/// A node holding others: a model with a `Drop` of its own cannot be taken apart, so it is never updated from another.
fn holding(
    label: &str,
    weight: u64,
    next: Option<Node>,
    rows: Vec<Vec<Node>>,
    named: BTreeMap<String, Vec<Node>>,
) -> Node {
    Node { label: label.to_owned(), weight, next: next.map(Box::new), rows, named }
}

/// `DEEP` nodes over `bottom`, each holding the one below it by `link`.
fn nodes(bottom: Node, link: fn(Node, u64) -> Node) -> Node {
    (0..DEEP).fold(bottom, link)
}

fn trees(bottom: Tree, link: fn(Tree, u64) -> Tree) -> Tree {
    (0..DEEP).fold(bottom, link)
}

/// Clones `deep`, compares it with its clone and with `other` (equal but at its deepest node), formats it and drops
/// all three; the formatting shows `node` `levels` times, and `elided` nodes cut at the depth bound.
fn walked<T: Clone + PartialEq + core::fmt::Debug>(deep: &T, other: &T, node: &str, levels: usize, elided: usize) {
    let copy = deep.clone();
    assert!(copy == *deep, "a clone equals what it was cloned from");
    assert!(*deep != *other, "a model that differs only at its deepest node is another");
    let formatted = format!("{deep:?}");
    assert_eq!(formatted.matches(node).count(), levels, "{formatted}");
    assert_eq!(formatted.matches('…').count(), elided, "{formatted}");
}

#[test]
fn a_record_nested_deep_through_each_place_is_cloned_compared_formatted_and_dropped() {
    on_a_normal_stack(|| {
        let next = |below, i| holding("", i, Some(below), Vec::new(), BTreeMap::new());
        let rows = |below, i| holding("", i, None, vec![Vec::new(), vec![below]], BTreeMap::new());
        let named = |below, i| holding("", i, None, Vec::new(), BTreeMap::from([("k".to_owned(), vec![below])]));
        for link in [next, rows, named] {
            walked(&nodes(node("a", 0), link), &nodes(node("b", 0), link), "Node {", 16, 1);
        }
    });
}

#[test]
fn a_choice_nested_deep_through_each_place_is_cloned_compared_formatted_and_dropped() {
    on_a_normal_stack(|| {
        // each branch holds the one below it on its left (boxed), beside an empty tree, or in a forest
        let left = |t: Tree, _| Tree::Branch(Branch { left: Box::new(t), right: vec![Tree::Empty] });
        let right = |t: Tree, _| Tree::Branch(Branch { left: Box::new(Tree::Empty), right: vec![t] });
        let inner = |t: Tree, i| Tree::Maybe(Maybe { inner: Some(Box::new(t)), tag: i });
        let (red, blue) = (Tree::Mark(Mark::Red), Tree::Mark(Mark::Blue));
        walked(&trees(red.clone(), left), &trees(blue.clone(), left), "Branch(Branch {", 16, 2);
        walked(&trees(red.clone(), right), &trees(blue.clone(), right), "Branch(Branch {", 16, 2);
        walked(&trees(red, inner), &trees(blue, inner), "Maybe(Maybe {", 16, 1);
    });
}

#[test]
fn a_shallow_model_formats_as_a_derived_debug_would() {
    let tree = Tree::Branch(Branch {
        left: Box::new(Tree::Maybe(Maybe { inner: None, tag: 7 })),
        right: vec![Tree::Empty, Tree::Mark(Mark::Red), Tree::Bare(Bare { size: 1 })],
    });
    assert_eq!(
        format!("{tree:?}"),
        "Branch(Branch { left: Maybe(Maybe { inner: None, tag: 7 }), right: [Empty, Mark(Red), Bare(Bare { size: 1 })] })"
    );
    let mut top = node("a", 1);
    top.next = Some(Box::new(node("b", 2)));
    top.rows = vec![Vec::new(), vec![node("c", 3)]];
    top.named = BTreeMap::from([("k".to_owned(), Vec::new())]);
    assert_eq!(
        format!("{top:?}"),
        concat!(
            r#"Node { label: "a", weight: 1, next: Some(Node { label: "b", weight: 2, next: None, rows: [], named: {} }), "#,
            r#"rows: [[], [Node { label: "c", weight: 3, next: None, rows: [], named: {} }]], named: {"k": []} }"#
        )
    );
    let pretty = [
        "Branch(",
        "    Branch {",
        "        left: Maybe(",
        "            Maybe {",
        "                inner: None,",
        "                tag: 7,",
        "            },",
        "        ),",
        "        right: [",
        "            Empty,",
        "            Mark(",
        "                Red,",
        "            ),",
        "            Bare(",
        "                Bare {",
        "                    size: 1,",
        "                },",
        "            ),",
        "        ],",
        "    },",
        ")",
    ];
    assert_eq!(format!("{tree:#?}"), pretty.join("\n"));
}

#[test]
fn models_that_differ_in_their_shape_are_unequal_and_a_clone_is_equal() {
    let mut top = node("a", 1);
    top.next = Some(Box::new(node("b", 2)));
    top.rows = vec![vec![node("c", 3)]];
    top.named = BTreeMap::from([("k".to_owned(), vec![node("d", 4)])]);
    let changed: [fn(&mut Node); 6] = [
        |n| n.next = None,
        |n| n.rows.push(Vec::new()),
        |n| n.rows[0].push(node("e", 5)),
        |n| n.named = BTreeMap::from([("j".to_owned(), vec![node("d", 4)])]),
        |n| n.named.insert("l".to_owned(), Vec::new()).map_or((), drop),
        |n| n.weight = 9,
    ];
    for change in changed {
        let mut other = top.clone();
        assert!(other == top, "a clone is equal");
        change(&mut other);
        assert!(other != top, "{other:?}");
    }
    let maybe = |inner: Option<Tree>, tag| Tree::Maybe(Maybe { inner: inner.map(Box::new), tag });
    assert!(maybe(Some(Tree::Empty), 1) != maybe(None, 1), "one inner and none");
    assert!(maybe(None, 1) != maybe(None, 2), "two tags");
    assert!(Tree::Empty != Tree::Mark(Mark::Red), "a text and a choice of texts");
    assert!(Tree::Bare(Bare { size: 1 }) == Tree::Bare(Bare { size: 1 }), "a record that holds none");
}

#[test]
fn a_model_that_holds_itself_round_trips() {
    let tree = Tree::Branch(Branch {
        left: Box::new(Tree::Maybe(Maybe { inner: Some(Box::new(Tree::Mark(Mark::Blue))), tag: 2 })),
        right: vec![Tree::Empty, Tree::Bare(Bare { size: 3 })],
    });
    let bytes = tree.to_cbor().expect("encodes");
    assert_eq!(Tree::from_cbor(&bytes), Ok(tree));
    let mut top = node("a", 1);
    top.rows = vec![vec![node("c", 3)]];
    let bytes = top.to_cbor().expect("encodes");
    assert_eq!(Node::from_cbor(&bytes), Ok(top));
}
