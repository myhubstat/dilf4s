//! The evaluator's and the proved call's errors are typed (AGENTS.md): every failure is a closed reason with structured
//! payloads and its typed cause, and a message exists only as a reason's `Display`. The source guard parses `src/` and
//! the proved call (`zk/cases/src/call.rs`), resolves every type by its full path, and refuses string-valued errors; the
//! cases below assert exact reasons, payloads and retained causes.
//!
//! The guard is a regression tripwire for these sources, not a proof. Its accepted limits, where it does not look:
//! - macro bodies;
//! - items declared inside function bodies;
//! - deliberately deep alias chains, past `FUEL` steps of resolution;
//! - in a qualified associated type (`<T as Trait<Args>>::Name`), array lengths in the trait's arguments
//!   (`TryFrom<[u8; 32]>` and `TryFrom<[u8; 64]>` are one shape, so the first such impl answers both), and a prelude
//!   trait name against its full path (`TryFrom` against `core::convert::TryFrom`: the two never match).

#![allow(clippy::panic, reason = "tests fail by panicking")]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use core::error::Error as _;
use std::path::{Path, PathBuf};

use dilf4s_core::cbor::TooLarge;
use dilf4s_core::error::{DecodeReason, IntegerBound, PathSegment as CodecPathSegment};
use dilf4s_core::generated::codec_errors::NotJson;
use dilf4s_core::generated::hash_errors::HashError;
use dilf4s_core::generated::jlvm_errors as views;
use dilf4s_core::generated::proofs_errors::{PoseidonError, PoseidonMerkleError, TrieError, TrieKeyReason};
use dilf4s_core::hash::{DomainTag, HashAlgorithm};
use dilf4s_core::{DecodeFailure, Preview};
use dilf4s_jlvm::{
    ArgumentCount, ArithmeticReason, Config, Construct, CryptoCause, CryptoReason, DomainReason, Gas, GasLimit,
    GasSchedule, InvalidIndex, Jlvm, JlvmError, JlvmErrorView, LimitReason, MalformedReason, Native, Op, PathRefusal,
    RemovedOp, Role, Site, TreeHead, TypeReason, Value, ValueKind, from_canonical, parse, parse_value,
};
use syn::visit::{self, Visit};
use syn::{
    Expr, ExprCall, ExprMethodCall, ExprPath, Field, GenericArgument, GenericParam, Generics, Ident, ImplItem,
    ImplItemFn, ImplItemType, Item, ItemEnum, ItemFn, ItemImpl, ItemMod, ItemStruct, ItemTrait, ItemType, ItemUnion,
    PathArguments, PathSegment, Stmt, TraitItemFn, TraitItemType, Type, TypeImplTrait, TypeParamBound, TypePath,
    UseTree,
};

/// A path from its crate's name, as the guard resolves it: `["dilf4s_jlvm", "crypto", "Result"]`.
type FullPath = Vec<String>;

/// How deep the guard follows imports and aliases: past it, a name resolves to nothing.
const FUEL: u8 = 32;

fn join(path: &[String], name: &str) -> FullPath {
    path.iter().cloned().chain([name.to_owned()]).collect()
}

fn segments(path: &syn::Path) -> FullPath {
    path.segments.iter().map(|segment| segment.ident.to_string()).collect()
}

/// The type arguments of a path's last segment.
fn type_args(path: &syn::Path) -> Vec<&Type> {
    path.segments.last().map(segment_type_args).unwrap_or_default()
}

/// The type arguments of a path segment.
fn segment_type_args(segment: &PathSegment) -> Vec<&Type> {
    match &segment.arguments {
        PathArguments::AngleBracketed(args) => args
            .args
            .iter()
            .filter_map(|arg| match arg {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The type and const arguments of a path's last segment, in order: what binds a type's type and const parameters
/// (`syn` reads a bare const name, `WIDTH`, as a type argument).
fn generic_args(path: &syn::Path) -> Vec<&GenericArgument> {
    match path.segments.last().map(|segment| &segment.arguments) {
        Some(PathArguments::AngleBracketed(args)) => {
            args.args.iter().filter(|arg| matches!(arg, GenericArgument::Type(_) | GenericArgument::Const(_))).collect()
        }
        _ => Vec::new(),
    }
}

/// The names of a declaration's type and const parameters.
fn parameters(generics: &Generics) -> impl Iterator<Item = String> + '_ {
    generics.params.iter().filter_map(|param| match param {
        GenericParam::Type(t) => Some(t.ident.to_string()),
        GenericParam::Const(c) => Some(c.ident.to_string()),
        GenericParam::Lifetime(_) => None,
    })
}

/// How a type is text.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Text {
    /// `alloc::string::String`, however named (`std`'s, the prelude's, an import's), or a reference to it
    String,
    /// `str`, behind a reference
    Str,
    /// a type alias of text, by its full path
    Alias(FullPath),
    /// an impl's associated type of text (`Self::Error`, `<T as Trait>::Error`), by its name
    Associated(String),
}

/// What builds an error's text where it is raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Built {
    /// `format!`
    Format,
    /// `from` or `new` of `String` or of an alias of text
    StringFn,
    /// `.to_string()`, or `ToString::to_string` called by path
    ToString,
}

/// A field whose name says it carries an error's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextField {
    Message,
    Reason,
}

impl TextField {
    fn of(name: &Ident) -> Option<Self> {
        match name.to_string().as_str() {
            "message" => Some(Self::Message),
            "reason" => Some(Self::Reason),
            _ => None,
        }
    }
}

/// A string-valued error the guard refuses.
#[derive(Debug, PartialEq, Eq)]
enum StringError {
    /// a `Result`, or an alias of one, whose error type is text
    Channel(Text),
    /// `Err(..)` of text built where it is raised
    RaisedText(Built),
    /// `map_err` to text built from the error, by a closure or a function passed by path
    MappedText(Built),
    /// an error type's `message` or `reason` field of text
    Field(TextField, Text),
    /// a parameter of `impl Into<..>` text
    IntoText(Text),
    /// an error type's tuple field of `&'static` text, written so or through an alias: `Variant(&'static str)`
    StaticPayload(Text),
}

/// The paths outside the scanned crates the guard knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    String,
    Str,
    Result,
    Err,
    Into,
    ErrorTrait,
    ToString,
}

impl Known {
    fn of(path: &[String]) -> Option<Self> {
        match path.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["alloc" | "std", "string", "String"] => Some(Self::String),
            ["str"] | ["core" | "std", "primitive", "str"] => Some(Self::Str),
            ["core" | "std", "result", "Result"] => Some(Self::Result),
            ["core" | "std", "result", "Result", "Err"] => Some(Self::Err),
            ["core" | "std", "convert", "Into"] => Some(Self::Into),
            ["core" | "std", "error", "Error"] => Some(Self::ErrorTrait),
            ["alloc" | "std", "string", "ToString"] => Some(Self::ToString),
            _ => None,
        }
    }

    /// The prelude's path for a name nothing in scope binds.
    fn prelude(name: &str) -> Option<FullPath> {
        let path: &[&str] = match name {
            "String" => &["alloc", "string", "String"],
            "Result" => &["core", "result", "Result"],
            "Err" => &["core", "result", "Result", "Err"],
            "Into" => &["core", "convert", "Into"],
            "ToString" => &["alloc", "string", "ToString"],
            _ => return None,
        };
        Some(path.iter().map(|segment| (*segment).to_owned()).collect())
    }
}

/// What a name denotes in a module.
enum Def<'a> {
    /// a module, by its full path
    Module(FullPath),
    /// a type alias: its parameters and its type, read in its module
    Alias(&'a Generics, &'a Type),
    /// an import of `path`, read in its module (`global`: written `::path`)
    Import { global: bool, path: FullPath },
    /// a struct, enum or union: its parameters, and every field of it or of its variants
    Nominal(&'a Generics, Vec<&'a Field>),
    /// any other item: a trait, function, constant or static
    Item,
}

/// A module's names and glob imports.
#[derive(Default)]
struct Module<'a> {
    names: BTreeMap<String, Def<'a>>,
    globs: Vec<(bool, FullPath)>,
}

/// An impl and the module it is in.
struct Impl<'a> {
    item: &'a ItemImpl,
    module: FullPath,
}

/// Where a type is read: its module, the type and const parameters in scope (each bound to its argument's text, or to
/// `None`: a parameter is never an alias of the module's), and the impl it is in (an index into `Crates::impls`).
#[derive(Clone)]
struct Env {
    module: FullPath,
    params: BTreeMap<String, Option<Text>>,
    imp: Option<usize>,
}

impl Env {
    fn of(module: &[String], generics: &Generics, imp: Option<usize>) -> Self {
        Self { module: module.to_vec(), params: parameters(generics).map(|name| (name, None)).collect(), imp }
    }
}

/// What a type path names in an environment.
enum Named<'a> {
    /// a type or const parameter: its argument's text, if bound to text
    Param(Option<Text>),
    /// an impl's associated type: its name, and its type read in its impl
    Associated { name: String, env: Env, ty: &'a Type },
    /// anything else, by its full path
    Path(FullPath),
}

/// A type's structure, for matching a trait's arguments: paths by full path, lifetimes left out, and `Any` for a
/// parameter or a type the guard does not read, which fits every shape.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Shape {
    Path(FullPath, Vec<Shape>),
    Reference(Box<Shape>),
    Slice(Box<Shape>),
    Array(Box<Shape>),
    Tuple(Vec<Shape>),
    Any,
}

impl Shape {
    /// Whether two shapes can be the same type: equal, but for `Any` on either side.
    fn fits(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Any, _) | (_, Self::Any) => true,
            (Self::Path(a, xs), Self::Path(b, ys)) => a == b && Self::all_fit(xs, ys),
            (Self::Reference(a), Self::Reference(b))
            | (Self::Slice(a), Self::Slice(b))
            | (Self::Array(a), Self::Array(b)) => a.fits(b),
            (Self::Tuple(xs), Self::Tuple(ys)) => Self::all_fit(xs, ys),
            _ => false,
        }
    }

    fn all_fit(xs: &[Self], ys: &[Self]) -> bool {
        xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| x.fits(y))
    }
}

/// A trait as a qualified path names it: its full path and its arguments' shapes.
struct TraitRef {
    path: FullPath,
    args: Vec<Shape>,
}

/// Where an error type `Crates::error_of` found is read.
enum Origin {
    /// in the environment `error_of` was given: the type is written in the path it was given
    Given,
    /// in a type alias's own environment: the alias fixes it, or it is a parameter's default
    Alias(Env),
}

/// The scanned modules, by full path, and their impls.
#[derive(Default)]
struct Crates<'a> {
    modules: BTreeMap<FullPath, Module<'a>>,
    impls: Vec<Impl<'a>>,
}

impl<'a> Crates<'a> {
    fn module_mut(&mut self, module: &[String]) -> &mut Module<'a> {
        self.modules.entry(module.to_vec()).or_default()
    }

    fn index(&mut self, module: &[String], items: &'a [Item]) {
        self.module_mut(module);
        for item in items {
            let (name, def) = match item {
                Item::Mod(m) => {
                    let path = join(module, &m.ident.to_string());
                    if let Some((_, items)) = &m.content {
                        self.index(&path, items);
                    }
                    (&m.ident, Def::Module(path))
                }
                Item::Type(t) => (&t.ident, Def::Alias(&t.generics, &t.ty)),
                Item::Struct(s) => (&s.ident, Def::Nominal(&s.generics, s.fields.iter().collect())),
                Item::Enum(e) => {
                    let fields = e.variants.iter().flat_map(|variant| variant.fields.iter()).collect();
                    (&e.ident, Def::Nominal(&e.generics, fields))
                }
                Item::Union(u) => (&u.ident, Def::Nominal(&u.generics, u.fields.named.iter().collect())),
                Item::Trait(t) => (&t.ident, Def::Item),
                Item::Fn(f) => (&f.sig.ident, Def::Item),
                Item::Const(c) => (&c.ident, Def::Item),
                Item::Static(s) => (&s.ident, Def::Item),
                Item::ExternCrate(c) => {
                    let name = c.rename.as_ref().map_or(&c.ident, |(_, rename)| rename);
                    (name, Def::Import { global: true, path: vec![c.ident.to_string()] })
                }
                Item::Use(u) => {
                    self.imports(module, u.leading_colon.is_some(), &[], &u.tree);
                    continue;
                }
                Item::Impl(i) => {
                    self.impls.push(Impl { item: i, module: module.to_vec() });
                    continue;
                }
                _ => continue,
            };
            self.module_mut(module).names.insert(name.to_string(), def);
        }
    }

    fn imports(&mut self, module: &[String], global: bool, prefix: &[String], tree: &UseTree) {
        match tree {
            UseTree::Path(p) => self.imports(module, global, &join(prefix, &p.ident.to_string()), &p.tree),
            UseTree::Group(g) => g.items.iter().for_each(|tree| self.imports(module, global, prefix, tree)),
            UseTree::Glob(_) => self.module_mut(module).globs.push((global, prefix.to_vec())),
            UseTree::Name(n) => self.import(module, global, prefix, &n.ident, &n.ident),
            UseTree::Rename(r) => self.import(module, global, prefix, &r.ident, &r.rename),
        }
    }

    /// `use prefix::ident as name;`, where `self` is the prefix itself.
    fn import(&mut self, module: &[String], global: bool, prefix: &[String], ident: &Ident, name: &Ident) {
        let path = if ident == "self" { prefix.to_vec() } else { join(prefix, &ident.to_string()) };
        let bound = if name == "self" { prefix.last().cloned() } else { Some(name.to_string()) };
        if let Some(bound) = bound.filter(|bound| bound != "_") {
            self.module_mut(module).names.insert(bound, Def::Import { global, path });
        }
    }

    /// The full path `path` names in `module`: through `crate`, `self`, `super`, the module's own items (which a glob
    /// import cannot shadow), its imports, its glob imports, then the prelude. Past the scanned modules a path
    /// continues as written.
    fn resolve(&self, module: &[String], global: bool, path: &[String], fuel: u8) -> Option<FullPath> {
        let fuel = fuel.checked_sub(1)?;
        let (first, rest) = path.split_first()?;
        let start = match first.as_str() {
            _ if global => vec![first.clone()],
            "crate" => vec![module.first()?.clone()],
            "self" => module.to_vec(),
            "super" => module.split_last()?.1.to_vec(),
            name => {
                self.name(module, name, fuel).or_else(|| Known::prelude(name)).unwrap_or_else(|| vec![first.clone()])
            }
        };
        rest.iter().try_fold(start, |at, segment| match segment.as_str() {
            "super" => Some(at.split_last()?.1.to_vec()),
            name if self.modules.contains_key(&at) => {
                Some(self.name(&at, name, fuel).unwrap_or_else(|| join(&at, name)))
            }
            name => Some(join(&at, name)),
        })
    }

    /// What `name` denotes in a scanned module: its own item or import, else a glob import's.
    fn name(&self, module: &[String], name: &str, fuel: u8) -> Option<FullPath> {
        let fuel = fuel.checked_sub(1)?;
        let scope = self.modules.get(module)?;
        match scope.names.get(name) {
            Some(Def::Import { global, path }) => self.resolve(module, *global, path, fuel),
            Some(Def::Module(path)) => Some(path.clone()),
            Some(Def::Alias(..) | Def::Nominal(..) | Def::Item) => Some(join(module, name)),
            None => scope.globs.iter().find_map(|(global, path)| {
                let from = self.resolve(module, *global, path, fuel)?;
                self.name(&from, name, fuel)
            }),
        }
    }

    fn def(&self, path: &[String]) -> Option<&Def<'a>> {
        let (name, module) = path.split_last()?;
        self.modules.get(module)?.names.get(name)
    }

    /// A type alias's module, parameters and type.
    fn alias<'p>(&self, path: &'p [String]) -> Option<(&'p [String], &'a Generics, &'a Type)> {
        match self.def(path)? {
            Def::Alias(generics, ty) => Some((path.split_last()?.1, *generics, *ty)),
            _ => None,
        }
    }

    fn resolve_path(&self, module: &[String], path: &syn::Path, fuel: u8) -> Option<FullPath> {
        self.resolve(module, path.leading_colon.is_some(), &segments(path), fuel)
    }

    fn is(&self, env: &Env, path: &syn::Path, known: Known) -> bool {
        self.resolve_path(&env.module, path, FUEL).and_then(|p| Known::of(&p)) == Some(known)
    }

    /// The full path of an impl's self type.
    fn self_path(&self, imp: &Impl<'a>, fuel: u8) -> Option<FullPath> {
        let Type::Path(p) = &*imp.item.self_ty else { return None };
        self.resolve_path(&imp.module, &p.path, fuel)
    }

    /// The full path of the type an associated type is looked up on: `Self` (its impl's self type) or a type path.
    fn owner(&self, env: &Env, ty: &Type, fuel: u8) -> Option<FullPath> {
        let Type::Path(p) = ty else { return None };
        if p.qself.is_none() && p.path.is_ident("Self") {
            return self.self_path(self.impls.get(env.imp?)?, fuel);
        }
        match self.named(env, p, fuel)? {
            Named::Path(path) => Some(path),
            Named::Param(_) | Named::Associated { .. } => None,
        }
    }

    /// The associated type `name` of an impl for `owner`, of the trait `of_trait` with arguments that fit its (of any
    /// trait when `None`), looked up first in the impl `prefer`.
    fn associated(
        &self,
        owner: &[String],
        of_trait: Option<&TraitRef>,
        name: &str,
        prefer: Option<usize>,
        fuel: u8,
    ) -> Option<Named<'a>> {
        prefer.into_iter().chain(0..self.impls.len()).find_map(|index| {
            let imp = self.impls.get(index)?;
            let ty = imp.item.items.iter().find_map(|item| match item {
                ImplItem::Type(t) if t.ident == name => Some(&t.ty),
                _ => None,
            })?;
            let env = Env::of(&imp.module, &imp.item.generics, Some(index));
            let matches = self.self_path(imp, fuel).as_deref() == Some(owner)
                && of_trait.is_none_or(|of_trait| self.implements(imp, &env, of_trait, fuel));
            matches.then(|| Named::Associated { name: name.to_owned(), env, ty })
        })
    }

    /// Whether `imp` implements `of_trait`: the same trait, with arguments that fit.
    fn implements(&self, imp: &Impl<'a>, env: &Env, of_trait: &TraitRef, fuel: u8) -> bool {
        imp.item.trait_.as_ref().is_some_and(|(_, path, _)| {
            let args: Vec<Shape> = path
                .segments
                .last()
                .map(segment_type_args)
                .unwrap_or_default()
                .into_iter()
                .map(|arg| self.shape(env, arg, fuel))
                .collect();
            self.resolve_path(&imp.module, path, fuel).as_ref() == Some(&of_trait.path)
                && Shape::all_fit(&args, &of_trait.args)
        })
    }

    /// The shape of `ty` read in `env`, through type aliases.
    fn shape(&self, env: &Env, ty: &Type, fuel: u8) -> Shape {
        let Some(fuel) = fuel.checked_sub(1) else { return Shape::Any };
        match ty {
            Type::Paren(t) => self.shape(env, &t.elem, fuel),
            Type::Group(t) => self.shape(env, &t.elem, fuel),
            Type::Reference(t) => Shape::Reference(Box::new(self.shape(env, &t.elem, fuel))),
            Type::Slice(t) => Shape::Slice(Box::new(self.shape(env, &t.elem, fuel))),
            Type::Array(t) => Shape::Array(Box::new(self.shape(env, &t.elem, fuel))),
            Type::Tuple(t) => Shape::Tuple(t.elems.iter().map(|elem| self.shape(env, elem, fuel)).collect()),
            Type::Path(t) => match self.named(env, t, fuel) {
                Some(Named::Path(path)) => {
                    if let Some((module, generics, aliased)) = self.alias(&path) {
                        return self.shape(&Env::of(module, generics, None), aliased, fuel);
                    }
                    let args = type_args(&t.path).into_iter().map(|arg| self.shape(env, arg, fuel)).collect();
                    Shape::Path(path, args)
                }
                Some(Named::Param(_) | Named::Associated { .. }) | None => Shape::Any,
            },
            _ => Shape::Any,
        }
    }

    /// What a type path names in `env`: a parameter in scope, `Self::Name` or `<Type as Trait>::Name`, or a full path.
    fn named(&self, env: &Env, ty: &TypePath, fuel: u8) -> Option<Named<'a>> {
        let fuel = fuel.checked_sub(1)?;
        let path = &ty.path;
        let name = path.segments.last()?.ident.to_string();
        match &ty.qself {
            Some(q) => {
                let owner = self.owner(env, &q.ty, fuel)?;
                let of_trait = match q.position.checked_sub(1) {
                    None => None,
                    Some(last) => {
                        let trait_path: FullPath = segments(path).into_iter().take(q.position).collect();
                        let args = segment_type_args(path.segments.iter().nth(last)?);
                        Some(TraitRef {
                            path: self.resolve(&env.module, path.leading_colon.is_some(), &trait_path, fuel)?,
                            args: args.into_iter().map(|arg| self.shape(env, arg, fuel)).collect(),
                        })
                    }
                };
                self.associated(&owner, of_trait.as_ref(), &name, env.imp, fuel)
            }
            None if path.segments.len() == 2 && path.segments.first()?.ident == "Self" => {
                let owner = self.self_path(self.impls.get(env.imp?)?, fuel)?;
                self.associated(&owner, None, &name, env.imp, fuel)
            }
            None => match path.get_ident().and_then(|ident| env.params.get(&ident.to_string())) {
                Some(bound) => Some(Named::Param(bound.clone())),
                None => self.resolve_path(&env.module, path, fuel).map(Named::Path),
            },
        }
    }

    /// The environment a type alias's type is read in: its module, and its parameters bound to the text of the use's
    /// arguments (read in `env`), else of their defaults.
    fn bind(&self, env: &Env, module: &[String], generics: &Generics, path: &syn::Path, fuel: u8) -> Env {
        let mut supplied = generic_args(path).into_iter();
        let mut bound = Env { module: module.to_vec(), params: BTreeMap::new(), imp: None };
        for param in &generics.params {
            match param {
                GenericParam::Type(t) => {
                    let text = match supplied.next() {
                        Some(GenericArgument::Type(arg)) => self.text(env, arg, fuel),
                        Some(_) => None,
                        None => t.default.as_ref().and_then(|default| self.text(&bound, default, fuel)),
                    };
                    bound.params.insert(t.ident.to_string(), text);
                }
                GenericParam::Const(c) => {
                    supplied.next();
                    bound.params.insert(c.ident.to_string(), None);
                }
                GenericParam::Lifetime(_) => {}
            }
        }
        bound
    }

    /// How `ty`, read in `env`, is text.
    fn text(&self, env: &Env, ty: &Type, fuel: u8) -> Option<Text> {
        let fuel = fuel.checked_sub(1)?;
        match ty {
            Type::Paren(t) => self.text(env, &t.elem, fuel),
            Type::Group(t) => self.text(env, &t.elem, fuel),
            Type::Reference(t) => self.text(env, &t.elem, fuel),
            Type::Path(t) => match self.named(env, t, fuel)? {
                Named::Param(bound) => bound,
                Named::Associated { name, env, ty } => self.text(&env, ty, fuel).map(|_| Text::Associated(name)),
                Named::Path(path) => match Known::of(&path) {
                    Some(Known::String) => Some(Text::String),
                    Some(Known::Str) => Some(Text::Str),
                    Some(Known::Result | Known::Err | Known::Into | Known::ErrorTrait | Known::ToString) => None,
                    None => {
                        let (module, generics, aliased) = self.alias(&path)?;
                        let bound = self.bind(env, module, generics, &t.path, fuel);
                        self.text(&bound, aliased, fuel).map(|_| Text::Alias(path))
                    }
                },
            },
            _ => None,
        }
    }

    /// A `&'static` reference to text, written so or through a type alias.
    fn static_text(&self, env: &Env, ty: &Type, fuel: u8) -> Option<Text> {
        let fuel = fuel.checked_sub(1)?;
        match ty {
            Type::Paren(t) => self.static_text(env, &t.elem, fuel),
            Type::Group(t) => self.static_text(env, &t.elem, fuel),
            Type::Reference(r) if r.lifetime.as_ref().is_some_and(|l| l.ident == "static") => {
                self.text(env, &r.elem, fuel)
            }
            Type::Path(t) => match self.named(env, t, fuel)? {
                Named::Path(path) => {
                    let (module, generics, aliased) = self.alias(&path)?;
                    let bound = self.bind(env, module, generics, &t.path, fuel);
                    self.static_text(&bound, aliased, fuel).map(|_| Text::Alias(path))
                }
                Named::Param(_) | Named::Associated { .. } => None,
            },
            _ => None,
        }
    }

    /// The text error of a `Result<T, E>`, or of an alias of a `Result`, decided where it is written: an alias whose
    /// error is text whatever its arguments is refused at its definition, not at each use.
    fn channel(&self, env: &Env, ty: &TypePath, fuel: u8) -> Option<Text> {
        let fuel = fuel.checked_sub(1)?;
        let Named::Path(path) = self.named(env, ty, fuel)? else { return None };
        if Known::of(&path) == Some(Known::Result) {
            return type_args(&ty.path).get(1).and_then(|error| self.text(env, error, fuel));
        }
        let (module, generics, Type::Path(aliased)) = self.alias(&path)? else { return None };
        let text = self.channel(&self.bind(env, module, generics, &ty.path, fuel), aliased, fuel)?;
        self.channel(&Env::of(module, generics, None), aliased, fuel).is_none().then_some(text)
    }

    /// The scanned structs, enums and unions a `Result<T, E>`'s error names.
    fn error_roots(&self, env: &Env, ty: &'a TypePath, fuel: u8) -> Vec<FullPath> {
        let mut roots = Vec::new();
        if let Some((origin, error)) = self.error_of(env, ty, fuel) {
            let env = match origin {
                Origin::Given => env.clone(),
                Origin::Alias(alias_env) => alias_env,
            };
            self.nominals(&env, error, fuel, &mut roots);
        }
        roots
    }

    /// The error type of a `Result`, or of an alias of one, with where it is read: an alias's error written as one of
    /// its own type parameters takes the use's argument (else the parameter's default, read in the alias); any other
    /// error an alias fixes is read where the alias that fixes it is written, whatever the use's arguments.
    fn error_of(&self, env: &Env, ty: &'a TypePath, fuel: u8) -> Option<(Origin, &'a Type)> {
        let fuel = fuel.checked_sub(1)?;
        let Named::Path(path) = self.named(env, ty, fuel)? else { return None };
        if Known::of(&path) == Some(Known::Result) {
            return type_args(&ty.path).get(1).map(|error| (Origin::Given, *error));
        }
        let (module, generics, Type::Path(aliased)) = self.alias(&path)? else { return None };
        let alias_env = Env::of(module, generics, None);
        let (origin, error) = self.error_of(&alias_env, aliased, fuel)?;
        if let Origin::Alias(_) = origin {
            return Some((origin, error));
        }
        let mut params = generics.params.iter().filter(|param| !matches!(param, GenericParam::Lifetime(_)));
        let name = match error {
            Type::Path(p) if p.qself.is_none() => p.path.get_ident(),
            _ => None,
        };
        let index = name.and_then(|name| {
            params.clone().position(|param| matches!(param, GenericParam::Type(t) if t.ident == *name))
        });
        let Some(index) = index else { return Some((Origin::Alias(alias_env), error)) };
        match generic_args(&ty.path).get(index) {
            Some(GenericArgument::Type(arg)) => Some((Origin::Given, arg)),
            Some(_) => None,
            None => match params.nth(index)? {
                GenericParam::Type(t) => t.default.as_ref().map(|default| (Origin::Alias(alias_env), default)),
                GenericParam::Const(_) | GenericParam::Lifetime(_) => None,
            },
        }
    }

    /// The scanned structs, enums and unions `ty` names, read in `env`: itself, its type arguments (a `Box`, `Option`
    /// or `Vec`'s contents), its elements, and through type aliases and associated types.
    fn nominals(&self, env: &Env, ty: &Type, fuel: u8, found: &mut Vec<FullPath>) {
        let Some(fuel) = fuel.checked_sub(1) else { return };
        match ty {
            Type::Paren(t) => self.nominals(env, &t.elem, fuel, found),
            Type::Group(t) => self.nominals(env, &t.elem, fuel, found),
            Type::Reference(t) => self.nominals(env, &t.elem, fuel, found),
            Type::Slice(t) => self.nominals(env, &t.elem, fuel, found),
            Type::Array(t) => self.nominals(env, &t.elem, fuel, found),
            Type::Tuple(t) => t.elems.iter().for_each(|elem| self.nominals(env, elem, fuel, found)),
            Type::Path(t) => {
                for arg in type_args(&t.path) {
                    self.nominals(env, arg, fuel, found);
                }
                match self.named(env, t, fuel) {
                    Some(Named::Path(path)) => {
                        if let Some((module, generics, aliased)) = self.alias(&path) {
                            self.nominals(&Env::of(module, generics, None), aliased, fuel, found);
                        } else if matches!(self.def(&path), Some(Def::Nominal(..))) {
                            found.push(path);
                        }
                    }
                    Some(Named::Associated { env, ty, .. }) => self.nominals(&env, ty, fuel, found),
                    Some(Named::Param(_)) | None => {}
                }
            }
            _ => {}
        }
    }

    /// Every scanned struct, enum and union reachable from `roots` through the types of their fields.
    fn reachable(&self, roots: Vec<FullPath>) -> BTreeSet<FullPath> {
        let mut seen = BTreeSet::new();
        let mut pending = roots;
        while let Some(path) = pending.pop() {
            if seen.contains(&path) {
                continue;
            }
            if let (Some(Def::Nominal(generics, fields)), Some((_, module))) = (self.def(&path), path.split_last()) {
                let env = Env::of(module, generics, None);
                for field in fields {
                    self.nominals(&env, &field.ty, FUEL, &mut pending);
                }
            }
            seen.insert(path);
        }
        seen
    }

    /// Whether a function's owner, `String::from`'s `String`, is text: `String`, or an alias of text.
    fn text_owner(&self, owner: &[String], fuel: u8) -> bool {
        Known::of(owner) == Some(Known::String)
            || self.alias(owner).is_some_and(|(module, generics, aliased)| {
                self.text(&Env::of(module, generics, None), aliased, fuel).is_some()
            })
    }
}

/// The visitor over one scanned file.
struct Guard<'s, 'a> {
    crates: &'s Crates<'a>,
    module: FullPath,
    /// the type and const parameters in scope, by declaration, innermost last
    generics: Vec<Vec<String>>,
    /// the impl being visited (an index into `Crates::impls`)
    imp: Option<usize>,
    /// the struct, enum or union whose fields are being visited
    owner: Option<FullPath>,
    /// each finding, with the type it is about when it counts only if that type is an error type
    found: Vec<(Option<FullPath>, StringError)>,
    /// the scanned structs, enums and unions used as errors (a `Result`'s error, or the type of an `Error` impl), from
    /// which the types an error carries are reached
    errors: Vec<FullPath>,
}

impl Guard<'_, '_> {
    fn env(&self) -> Env {
        let params = self.generics.iter().flatten().map(|name| (name.clone(), None)).collect();
        Env { module: self.module.clone(), params, imp: self.imp }
    }

    fn scoped(&mut self, generics: &Generics, visit: impl FnOnce(&mut Self)) {
        self.generics.push(parameters(generics).collect());
        visit(self);
        self.generics.pop();
    }

    fn owning(&mut self, name: &Ident, generics: &Generics, visit: impl FnOnce(&mut Self)) {
        let outer = self.owner.replace(join(&self.module, &name.to_string()));
        self.scoped(generics, visit);
        self.owner = outer;
    }

    /// What builds text in `expr`, an error raised or mapped.
    fn built(&self, expr: &Expr) -> Option<Built> {
        match expr {
            Expr::Macro(m) => m.mac.path.segments.last().filter(|s| s.ident == "format").map(|_| Built::Format),
            Expr::Call(c) => match &*c.func {
                Expr::Path(f) => self.called(f),
                _ => None,
            },
            Expr::MethodCall(m) if m.method == "to_string" && m.args.is_empty() => Some(Built::ToString),
            Expr::Paren(e) => self.built(&e.expr),
            Expr::Group(e) => self.built(&e.expr),
            Expr::Block(b) => match b.block.stmts.as_slice() {
                [Stmt::Expr(e, None)] => self.built(e),
                _ => None,
            },
            _ => None,
        }
    }
}

impl Guard<'_, '_> {
    /// What a called function builds: `ToString::to_string` however named (`<_ as ToString>::to_string` too), or
    /// `from`/`new` of `String` or an alias of text.
    fn called(&self, function: &ExprPath) -> Option<Built> {
        let path = self.crates.resolve_path(&self.module, &function.path, FUEL)?;
        let (name, owner) = path.split_last()?;
        match (name.as_str(), Known::of(owner)) {
            ("to_string", Some(Known::ToString)) => Some(Built::ToString),
            ("from" | "new", _) if self.crates.text_owner(owner, FUEL) => Some(Built::StringFn),
            _ => None,
        }
    }
}

impl<'a> Visit<'a> for Guard<'_, 'a> {
    fn visit_item_mod(&mut self, node: &'a ItemMod) {
        self.module.push(node.ident.to_string());
        visit::visit_item_mod(self, node);
        self.module.pop();
    }

    fn visit_item_impl(&mut self, node: &'a ItemImpl) {
        let index = self.crates.impls.iter().position(|imp| core::ptr::eq(imp.item, node));
        let error_impl =
            node.trait_.as_ref().is_some_and(|(_, path, _)| self.crates.is(&self.env(), path, Known::ErrorTrait));
        if let Some(owner) = index.and_then(|i| self.crates.impls.get(i)).filter(|_| error_impl) {
            self.errors.extend(self.crates.self_path(owner, FUEL));
        }
        let outer = core::mem::replace(&mut self.imp, index);
        self.scoped(&node.generics, |guard| visit::visit_item_impl(guard, node));
        self.imp = outer;
    }

    fn visit_item_struct(&mut self, node: &'a ItemStruct) {
        self.owning(&node.ident, &node.generics, |guard| visit::visit_item_struct(guard, node));
    }

    fn visit_item_enum(&mut self, node: &'a ItemEnum) {
        self.owning(&node.ident, &node.generics, |guard| visit::visit_item_enum(guard, node));
    }

    fn visit_item_union(&mut self, node: &'a ItemUnion) {
        self.owning(&node.ident, &node.generics, |guard| visit::visit_item_union(guard, node));
    }

    fn visit_item_fn(&mut self, node: &'a ItemFn) {
        self.scoped(&node.sig.generics, |guard| visit::visit_item_fn(guard, node));
    }

    fn visit_item_trait(&mut self, node: &'a ItemTrait) {
        self.scoped(&node.generics, |guard| visit::visit_item_trait(guard, node));
    }

    fn visit_item_type(&mut self, node: &'a ItemType) {
        self.scoped(&node.generics, |guard| visit::visit_item_type(guard, node));
    }

    fn visit_impl_item_fn(&mut self, node: &'a ImplItemFn) {
        self.scoped(&node.sig.generics, |guard| visit::visit_impl_item_fn(guard, node));
    }

    fn visit_impl_item_type(&mut self, node: &'a ImplItemType) {
        self.scoped(&node.generics, |guard| visit::visit_impl_item_type(guard, node));
    }

    fn visit_trait_item_fn(&mut self, node: &'a TraitItemFn) {
        self.scoped(&node.sig.generics, |guard| visit::visit_trait_item_fn(guard, node));
    }

    fn visit_trait_item_type(&mut self, node: &'a TraitItemType) {
        self.scoped(&node.generics, |guard| visit::visit_trait_item_type(guard, node));
    }

    fn visit_type_path(&mut self, node: &'a TypePath) {
        let env = self.env();
        self.found.extend(self.crates.channel(&env, node, FUEL).map(|text| (None, StringError::Channel(text))));
        self.errors.extend(self.crates.error_roots(&env, node, FUEL));
        visit::visit_type_path(self, node);
    }

    fn visit_type_impl_trait(&mut self, node: &'a TypeImplTrait) {
        let env = self.env();
        let into: Vec<(Option<FullPath>, StringError)> = node
            .bounds
            .iter()
            .filter_map(|bound| match bound {
                TypeParamBound::Trait(t) if self.crates.is(&env, &t.path, Known::Into) => Some(&t.path),
                _ => None,
            })
            .filter_map(|path| type_args(path).first().and_then(|arg| self.crates.text(&env, arg, FUEL)))
            .map(|text| (None, StringError::IntoText(text)))
            .collect();
        self.found.extend(into);
        visit::visit_type_impl_trait(self, node);
    }

    fn visit_field(&mut self, node: &'a Field) {
        let env = self.env();
        let found = match &node.ident {
            Some(name) => TextField::of(name)
                .zip(self.crates.text(&env, &node.ty, FUEL))
                .map(|(field, text)| StringError::Field(field, text)),
            None => self.crates.static_text(&env, &node.ty, FUEL).map(StringError::StaticPayload),
        };
        if let Some(owner) = &self.owner {
            self.found.extend(found.map(|error| (Some(owner.clone()), error)));
        }
        visit::visit_field(self, node);
    }

    fn visit_expr_call(&mut self, node: &'a ExprCall) {
        let raised = match (&*node.func, node.args.first()) {
            (Expr::Path(f), Some(arg)) if node.args.len() == 1 && self.crates.is(&self.env(), &f.path, Known::Err) => {
                self.built(arg)
            }
            _ => None,
        };
        self.found.extend(raised.map(|built| (None, StringError::RaisedText(built))));
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'a ExprMethodCall) {
        let mapped = match node.args.first() {
            Some(Expr::Closure(c)) if node.method == "map_err" && node.args.len() == 1 => self.built(&c.body),
            Some(Expr::Path(f)) if node.method == "map_err" && node.args.len() == 1 => self.called(f),
            _ => None,
        };
        self.found.extend(mapped.map(|built| (None, StringError::MappedText(built))));
        visit::visit_expr_method_call(self, node);
    }
}

/// A source the guard reads: its module's full path (`"dilf4s_jlvm::crypto"`) and its text.
struct Source<'t> {
    module: &'t str,
    text: &'t str,
}

/// The guard over the sources of one or more crates, resolved together: each source's findings, in order. A field
/// finding counts only in a type an error carries: an error type of any of the sources, or a type reachable from one
/// through its fields (a reason, a payload).
fn guard(sources: &[Source<'_>]) -> Vec<Vec<StringError>> {
    let files: Vec<syn::File> =
        sources.iter().map(|s| syn::parse_file(s.text).unwrap_or_else(|e| panic!("{}: {e}", s.module))).collect();
    let modules: Vec<FullPath> = sources.iter().map(|s| s.module.split("::").map(str::to_owned).collect()).collect();
    let mut crates = Crates::default();
    for (module, file) in modules.iter().zip(&files) {
        crates.index(module, &file.items);
    }
    let visits: Vec<Guard<'_, '_>> = modules
        .into_iter()
        .zip(&files)
        .map(|(module, file)| {
            let mut guard = Guard {
                crates: &crates,
                module,
                generics: Vec::new(),
                imp: None,
                owner: None,
                found: Vec::new(),
                errors: Vec::new(),
            };
            guard.visit_file(file);
            guard
        })
        .collect();
    let errors = crates.reachable(visits.iter().flat_map(|visit| visit.errors.iter().cloned()).collect());
    visits
        .into_iter()
        .map(|visit| {
            visit
                .found
                .into_iter()
                .filter(|(owner, _)| owner.as_ref().is_none_or(|owner| errors.contains(owner)))
                .map(|(_, error)| error)
                .collect()
        })
        .collect()
}

fn sources() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<PathBuf> = std::fs::read_dir(root.join("src"))
        .unwrap_or_else(|e| panic!("src: {e}"))
        .map(|entry| entry.unwrap_or_else(|e| panic!("src: {e}")).path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    files.push(root.join("../zk/cases/src/call.rs"));
    files.sort();
    files
}

/// The module a scanned file is: `src/lib.rs` the evaluator's root, `src/name.rs` its `name`, and the proved call.
fn module_of(file: &Path) -> String {
    let stem = file.file_stem().and_then(|stem| stem.to_str()).unwrap_or_else(|| panic!("{}", file.display()));
    match (file.ends_with("zk/cases/src/call.rs"), stem) {
        (true, _) => String::from("dilf4s_zk_cases::call"),
        (false, "lib") => String::from("dilf4s_jlvm"),
        (false, name) => format!("dilf4s_jlvm::{name}"),
    }
}

#[test]
fn no_string_valued_error_remains() {
    let files = sources();
    assert_eq!(files.len(), 20, "the nineteen evaluator sources and the proved call: {files:?}");
    let read: Vec<(String, String)> = files
        .iter()
        .map(|file| {
            (module_of(file), std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display())))
        })
        .collect();
    let scanned: Vec<Source<'_>> = read.iter().map(|(module, text)| Source { module, text }).collect();
    let found: Vec<(&PathBuf, Vec<StringError>)> =
        files.iter().zip(guard(&scanned)).filter(|(_, errors)| !errors.is_empty()).collect();
    assert!(found.is_empty(), "string-valued errors: {found:#?}");
}

/// The guard applied to one source on its own, the root of crate `k`.
fn scan(text: &str) -> Vec<StringError> {
    guard(&[Source { module: "k", text }]).into_iter().flatten().collect()
}

fn alias(path: &str) -> Text {
    Text::Alias(path.split("::").map(str::to_owned).collect())
}

#[test]
fn the_guard_refuses_text_in_a_results_error_position() {
    for (source, text) in [
        ("fn f() -> Result<u8, alloc::string::String> {}", Text::String),
        ("fn f() -> Result<u8, &'static str,> {}", Text::Str),
        ("fn f() -> core::result::Result<\n    u8,\n    String, // why\n> {}", Text::String),
        ("fn f() -> std::result::Result<u8, std::string::String> {}", Text::String),
        ("fn f() -> ::core::result::Result<u8, ::alloc::string::String> {}", Text::String),
        ("fn f<'a>() -> Result<u8, &'a mut str> {}", Text::Str),
        ("fn f() -> Result<Vec<u8>, &str> {}", Text::Str),
        ("fn f() -> Result<(), &core::primitive::str> {}", Text::Str),
        ("fn f() -> Result<(), /* diagnostic */ String> {}", Text::String),
        // a comment opener inside a string literal is text, not a comment
        ("const S: &str = \"/*\";\nfn f() -> Result<(), String> {}\nconst T: &str = \"*/\";", Text::String),
        ("use alloc::string::String as Message;\nfn f() -> Result<(), Message> {}", Text::String),
        ("fn f() -> Option<Result<u8, String>> {}", Text::String),
        ("fn f() {\n    let x = v.iter().collect::<Result<Vec<u8>, String>>();\n}", Text::String),
        ("type Res<T> = Result<T, String>;\nfn f() -> Res<u8> {}", Text::String),
        ("type Res<T, E = String> = Result<T, E>;\nfn f() -> Res<u8> {}", Text::String),
        ("type Res<T, E> = Result<T, E>;\nfn f() -> Res<u8, &'static str> {}", Text::Str),
        ("type Fallible<'a, T, E> = Result<T, &'a E>;\nfn f() -> Fallible<'static, (), str> {}", Text::Str),
        ("type R<T, const N: usize, E> = Result<[T; N], E>;\nfn f() -> R<u8, WIDTH, String> {}", Text::String),
        ("type R<T, const N: usize, E> = Result<[T; N], E>;\nfn f() -> R<u8, 4, String> {}", Text::String),
        ("type A<T, E> = Result<T, E>;\ntype B<E> = A<u8, E>;\nfn f() -> B<String> {}", Text::String),
        ("type Wrap<E> = E;\nfn f() -> Result<(), Wrap<String>> {}", alias("k::Wrap")),
        (
            "type Msg = std::string::String;\ntype Note<'a> = &'a Msg;\nfn f() -> Result<u8, Note<'static>> {}",
            alias("k::Note"),
        ),
        (
            "impl TryFrom<u8> for X {\n    type Error = String;\n    fn try_from(v: u8) -> Result<Self, Self::Error> {}\n}",
            Text::Associated(String::from("Error")),
        ),
        (
            "impl TryFrom<u8> for X {\n    type Error = &'static str;\n    fn f() -> Result<Self, <Self as TryFrom<u8>>::Error> {}\n}",
            Text::Associated(String::from("Error")),
        ),
        // the qualified trait decides which associated type is meant
        (
            "trait Parse {\n    type Item;\n}\ntrait Codec {\n    type Item;\n}\nstruct Parser;\nstruct Typed;\n\
             impl Parse for Parser {\n    type Item = Typed;\n    fn f() -> Result<(), <Self as Codec>::Item> {}\n}\n\
             impl Codec for Parser {\n    type Item = String;\n}",
            Text::Associated(String::from("Item")),
        ),
        (
            "struct Parser;\nimpl Codec for Parser {\n    type Item = String;\n}\nfn f() -> Result<(), <Parser as Codec>::Item> {}",
            Text::Associated(String::from("Item")),
        ),
    ] {
        assert_eq!(scan(source), [StringError::Channel(text)], "{source}");
    }
}

#[test]
fn the_guard_refuses_text_built_or_carried_as_an_error() {
    for (source, error) in [
        ("fn f() -> Result<u8, E> { Err(format!(\"{x}\")) }", StringError::RaisedText(Built::Format)),
        ("fn f() -> Result<u8, E> { Err(alloc::format!(\"{x}\")) }", StringError::RaisedText(Built::Format)),
        ("fn f() -> Result<u8, E> { Result::Err(format!(\"{x}\")) }", StringError::RaisedText(Built::Format)),
        ("fn f() -> Result<u8, E> { Err(String::from(\"x\")) }", StringError::RaisedText(Built::StringFn)),
        ("fn f() -> Result<u8, E> { Err(std::string::String::new()) }", StringError::RaisedText(Built::StringFn)),
        (
            "type Diagnostic = String;\nfn f() {\n    let _: Result<(), E> = Err(Diagnostic::from(\"invalid\"));\n}",
            StringError::RaisedText(Built::StringFn),
        ),
        ("fn f() -> Result<u8, E> { Err(e.to_string()) }", StringError::RaisedText(Built::ToString)),
        ("fn f() -> R { g().map_err(|e| format!(\"{e}\")) }", StringError::MappedText(Built::Format)),
        ("fn f() -> R { g().map_err(|_| alloc::format!(\"x\")) }", StringError::MappedText(Built::Format)),
        ("fn f() -> R { g().map_err(|e| e.to_string()) }", StringError::MappedText(Built::ToString)),
        ("fn f() -> R { g().map_err(|e| { e.to_string() }) }", StringError::MappedText(Built::ToString)),
        (
            "fn f() {\n    let r = parse(text).map_err(|e| alloc::string::ToString::to_string(&e));\n}",
            StringError::MappedText(Built::ToString),
        ),
        (
            "fn f() -> R { g().map_err(|e| std::string::ToString::to_string(&e)) }",
            StringError::MappedText(Built::ToString),
        ),
        ("fn f() -> R { g().map_err(|e| ToString::to_string(&e)) }", StringError::MappedText(Built::ToString)),
        ("fn f() -> R { g().map_err(|e| <_ as ToString>::to_string(&e)) }", StringError::MappedText(Built::ToString)),
        (
            "use alloc::string::ToString;\nfn f() -> Result<u8, E> { Err(ToString::to_string(&e)) }",
            StringError::RaisedText(Built::ToString),
        ),
        ("fn f() -> R { g().map_err(|e| String::from(e.to_string())) }", StringError::MappedText(Built::StringFn)),
        ("fn f() -> R { g().map_err(ToString::to_string) }", StringError::MappedText(Built::ToString)),
        ("fn f() -> R { g().map_err(alloc::string::ToString::to_string) }", StringError::MappedText(Built::ToString)),
        ("fn f() -> R { g().map_err(<_ as ToString>::to_string) }", StringError::MappedText(Built::ToString)),
        ("fn f() -> R { g().map_err(String::from) }", StringError::MappedText(Built::StringFn)),
        (
            "type Diagnostic = String;\nfn f() -> R { g().map_err(Diagnostic::from) }",
            StringError::MappedText(Built::StringFn),
        ),
        ("fn bad(why: impl Into<String>) -> E {}", StringError::IntoText(Text::String)),
        // an error type, by an `Error` impl or as a `Result`'s error, carries no message or fixed text
        (
            "struct E {\n    message: String,\n}\nimpl core::error::Error for E {}",
            StringError::Field(TextField::Message, Text::String),
        ),
        (
            "use std::error::Error;\nenum E {\n    Bad { reason: &'static str },\n}\nimpl Error for E {}",
            StringError::Field(TextField::Reason, Text::Str),
        ),
        ("enum E {\n    Bad(&'static str),\n}\nimpl std::error::Error for E {}", StringError::StaticPayload(Text::Str)),
        (
            "type Detail = &'static str;\nenum ParseError {\n    Invalid(Detail),\n}\nfn f() -> Result<(), ParseError> {}",
            StringError::StaticPayload(alias("k::Detail")),
        ),
    ] {
        assert_eq!(scan(source), [error], "{source}");
    }
}

#[test]
fn the_guard_accepts_text_as_data() {
    for source in [
        "fn f() -> Option<alloc::string::String> {}",
        "fn f() -> Option<String> {}",
        "fn f() -> Result<Vec<alloc::string::String>, JlvmError> {}",
        "fn f() -> Result<String, JlvmError> {}",
        "fn f() -> Result<(String, &'static str), JlvmError> {}",
        "fn f() -> Result<fn(&str) -> String, JlvmError> {}",
        "fn f() -> BTreeMap<u32, String> {}",
        "fn f() -> std::io::Result<String> {}",
        "type Name = String;\nfn f() -> Result<Name, JlvmError> {}",
        "type Res<T, E> = Result<T, E>;\nfn f() -> Res<String, JlvmError> {}",
        "type R<T, const N: usize, E> = Result<[T; N], E>;\nfn f() -> R<String, WIDTH, JlvmError> {}",
        "type Result<T> = core::result::Result<T, JlvmError>;\nfn f() -> Result<String> {}",
        "struct String;\nfn f() -> Result<(), String> {}",
        // a type parameter is not the module's alias of the same name
        "type Error = String;\nfn relay<Error>(e: Error) -> Result<(), Error> { Err(e) }",
        "type Error = String;\nimpl<Error> Relay<Error> {\n    fn f(e: Error) -> Result<(), Error> { Err(e) }\n}",
        "fn f(e: E) -> Result<u8, E> { Err(e) }",
        "trait Parse {\n    type Item;\n}\ntrait Codec {\n    type Item;\n}\nstruct Parser;\nstruct Typed;\n\
         impl Parse for Parser {\n    type Item = String;\n    fn f() -> Result<(), <Self as Codec>::Item> {}\n}\n\
         impl Codec for Parser {\n    type Item = Typed;\n}",
        // text in a type that is not an error type is data
        "struct LogEntry {\n    message: alloc::string::String,\n}",
        "enum Token {\n    Keyword(&'static str),\n}",
        "struct S<'a> {\n    name: String,\n    view: &'a str,\n}",
        "struct Key<'a>(&'a str);",
        "enum E {\n    Unbound { name: String },\n}\nfn f() -> Result<(), E> {}",
        "fn f() -> impl Into<u64> {}",
        // a typed constructor or conversion passed to `map_err` keeps the error typed
        "fn f() -> R { g().map_err(Rejected::Tag) }",
        "fn f() -> R { g().map_err(JlvmError::from) }",
        "fn f() -> R { g().map_err(Into::into) }",
        "type Typed = Failure;\nfn f() -> R { g().map_err(Typed::from) }",
        // the presentation boundary renders an error into its view's message, never into an error
        "impl JlvmError {\n    pub fn view(&self) -> JlvmErrorView {\n        let message = alloc::string::ToString::to_string(self);\n        \
         JlvmErrorView::Malformed { message }\n    }\n}",
        "type Diagnostic = Typed;\nfn f() -> Result<(), E> { Err(Diagnostic::from(x)) }",
        "/* fn f() -> Result<u8, String> {} */\nfn f() -> u8 {}",
        "/* outer /* inner */ Result<u8, String> */\nfn f() -> u8 {}",
        "const S: &str = \"Result<u8, String>\";",
    ] {
        assert_eq!(scan(source), Vec::<StringError>::new(), "{source}");
    }
}

#[test]
fn a_name_resolves_by_its_full_path_through_imports_and_a_local_item_shadows_a_glob() {
    let sources = [
        Source { module: "k", text: "mod a;\npub use a::Error as Reexported;" },
        Source { module: "k::a", text: "pub type Error = String;\nfn f() -> Result<(), Error> {}" },
        Source { module: "k::b", text: "enum Error {\n    A,\n}\nfn g() -> Result<(), Error> {}" },
        Source { module: "k::c", text: "struct Error;\nfn g() -> Result<(), self::Error> {}" },
        Source { module: "k::d", text: "type Error = crate::Typed;\nfn g() -> Result<(), Error> {}" },
        Source { module: "k::e", text: "use crate::a::Error;\nfn h() -> Result<(), Error> {}" },
        // a local `Error` does not hide another module's alias named by its full path
        Source {
            module: "k::f",
            text: "struct Error;\nfn h() -> Result<(), crate::a::Error> {}\nfn i() -> Result<(), Error> {}",
        },
        Source { module: "k::g", text: "use crate::a::*;\nfn h() -> Result<(), Error> {}" },
        Source { module: "k::h", text: "use crate::a::*;\nstruct Error;\nfn h() -> Result<(), Error> {}" },
        Source { module: "k::i", text: "use super::a::Error as Message;\nfn h() -> Result<(), Message> {}" },
        Source {
            module: "k::j",
            text: "mod inner {\n    use super::super::a::Error;\n    fn h() -> Result<(), Error> {}\n}\n\
                   mod tests {\n    use super::*;\n    fn t() -> Result<(), Error> {}\n}\nstruct Error;",
        },
        Source { module: "other::m", text: "fn h() -> Result<(), k::Reexported> {}" },
        // an error type declared in one module and named as an error in another
        Source { module: "k::l", text: "pub enum Failure {\n    Bad(&'static str),\n}" },
        Source { module: "k::n", text: "fn h() -> Result<(), crate::l::Failure> {}" },
    ];
    let a = || vec![StringError::Channel(alias("k::a::Error"))];
    assert_eq!(
        guard(&sources),
        [
            vec![],
            a(),
            vec![],
            vec![],
            vec![],
            a(),
            a(),
            a(),
            vec![],
            a(),
            a(),
            a(),
            vec![StringError::StaticPayload(Text::Str)],
            vec![],
        ],
        "k, k::a .. k::j, other::m, k::l, k::n"
    );
}

#[test]
fn the_text_check_reaches_every_type_an_error_carries() {
    for (source, found) in [
        // a reason enum an error carries
        (
            "enum DomainReason {\n    InvalidInput { reason: String },\n}\n\
             enum JlvmError {\n    Domain { op: Site, reason: DomainReason },\n}\nfn f() -> Result<(), JlvmError> {}",
            vec![StringError::Field(TextField::Reason, Text::String)],
        ),
        // an error named through an alias, with no Error impl
        (
            "struct Failure {\n    message: String,\n}\ntype ParseFailure = Failure;\nfn f() -> Result<(), ParseFailure> {}",
            vec![StringError::Field(TextField::Message, Text::String)],
        ),
        // through a Box, a Vec and an Option
        (
            "struct A {\n    message: String,\n}\nstruct B(&'static str);\n\
             enum E {\n    One(Box<A>),\n    Two { all: Vec<Option<B>> },\n}\nimpl core::error::Error for E {}",
            vec![StringError::Field(TextField::Message, Text::String), StringError::StaticPayload(Text::Str)],
        ),
        // an error named through a `Result` alias's error parameter, its argument or its default
        (
            "struct ParseFailure {\n    message: String,\n}\ntype Result<T, E = JlvmError> = core::result::Result<T, E>;\n\
             fn f() -> Result<(), ParseFailure> {}",
            vec![StringError::Field(TextField::Message, Text::String)],
        ),
        (
            "struct JlvmError {\n    message: String,\n}\ntype Result<T, E = JlvmError> = core::result::Result<T, E>;\n\
             fn f() -> Result<()> {}",
            vec![StringError::Field(TextField::Message, Text::String)],
        ),
        (
            "struct Failure {\n    reason: String,\n}\ntype A<T, E> = core::result::Result<T, E>;\ntype B<'a, E> = A<&'a u8, E>;\n\
             fn f() -> B<'static, Failure> {}",
            vec![StringError::Field(TextField::Reason, Text::String)],
        ),
        (
            "struct Data {\n    message: String,\n}\ntype Result<T, E = Typed> = core::result::Result<T, E>;\nfn f() -> Result<Data> {}",
            vec![],
        ),
        // an inner alias's default is read where that alias is written, not as the outer alias's same-named parameter
        (
            "struct Typed;\nstruct Data {\n    message: String,\n}\ntype Inner<T, E = Typed> = core::result::Result<T, E>;\n\
             type Outer<Typed> = Inner<Typed>;\nfn f() -> Outer<Data> {}",
            vec![],
        ),
        (
            "struct Typed {\n    message: String,\n}\nstruct Data;\ntype Inner<T, E = Typed> = core::result::Result<T, E>;\n\
             type Outer<Typed> = Inner<Typed>;\nfn f() -> Outer<Data> {}",
            vec![StringError::Field(TextField::Message, Text::String)],
        ),
        // an error an alias fixes is that alias's, whatever the use's arguments
        (
            "struct Failure {\n    message: String,\n}\ntype Res<T> = core::result::Result<T, Failure>;\n\
             type Wrap<Failure> = Res<Failure>;\nfn f() -> Wrap<u8> {}",
            vec![StringError::Field(TextField::Message, Text::String)],
        ),
        // data an error carries, and text only an Ok value reaches, stay data
        (
            "struct Ctx {\n    name: String,\n}\nenum E {\n    At(Ctx),\n}\nstruct LogEntry {\n    message: String,\n}\n\
             struct Log {\n    entries: Vec<LogEntry>,\n}\nfn f() -> Result<Log, E> {}",
            vec![],
        ),
    ] {
        assert_eq!(scan(source), found, "{source}");
    }
    // across modules: the reason is declared apart from the error that carries it
    assert_eq!(
        guard(&[
            Source { module: "k::reasons", text: "pub enum Reason {\n    Bad { reason: String },\n}" },
            Source { module: "k::errors", text: "pub enum Error {\n    At(crate::reasons::Reason),\n}" },
            Source { module: "k::ops", text: "fn f() -> Result<(), crate::errors::Error> {}" },
        ]),
        [vec![StringError::Field(TextField::Reason, Text::String)], vec![], vec![]]
    );
}

#[test]
fn a_qualified_associated_type_is_the_impl_of_that_trait_with_those_arguments() {
    let text_impl = "impl<'a> TryFrom<&'a [u8]> for Program {\n    type Error = String;\n}\n";
    let typed_impl = "impl TryFrom<&str> for Program {\n    type Error = Typed;\n}\n";
    let declared = "struct Program;\nstruct Typed;\n";
    let typed_use = "fn f() -> Result<Program, <Program as TryFrom<&str>>::Error> {}";
    let text_use = "fn g() -> Result<Program, <Program as TryFrom<&[u8]>>::Error> {}";
    for impls in [[text_impl, typed_impl], [typed_impl, text_impl]] {
        let impls = impls.concat();
        let typed = format!("{declared}{impls}{typed_use}");
        assert_eq!(scan(&typed), Vec::<StringError>::new(), "{typed}");
        let text = format!("{declared}{impls}{text_use}");
        assert_eq!(scan(&text), [StringError::Channel(Text::Associated(String::from("Error")))], "{text}");
    }
}

fn run(source: &str) -> JlvmError {
    let program = parse(source).unwrap_or_else(|e| panic!("{source}: {e}"));
    let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
    match jlvm.evaluate(&program, &Value::Null, &BTreeMap::new(), &Config::default()).result {
        Err(e) => e,
        Ok(v) => panic!("{source}: accepted as {v:?}"),
    }
}

#[test]
fn each_kind_carries_its_typed_reason() {
    assert_eq!(
        run(r#"{"upper": [1]}"#),
        JlvmError::Type {
            op: Site::JlvmOp(Op::Upper),
            reason: TypeReason::Expected { expected: &[ValueKind::Text], actual: ValueKind::Int, role: Role::Argument },
        }
    );
    assert_eq!(
        run(r#"{"upper": [1, 2]}"#),
        JlvmError::Arity { op: Site::JlvmOp(Op::Upper), expected: ArgumentCount::Exactly(1), actual: 2 }
    );
    assert_eq!(
        run(r#"{"split": ["a", ""]}"#),
        JlvmError::Domain { op: Site::JlvmOp(Op::Split), reason: DomainReason::EmptySeparator }
    );
    assert_eq!(
        run(r#"{"bn254_add": [{"unhex": "0x00"}, {"unhex": "0x00"}]}"#),
        JlvmError::Crypto {
            op: Site::JlvmOp(Op::Bn254Add),
            reason: CryptoReason::ByteWidth { role: Role::A, expected: 64, actual: 1 },
        }
    );
    assert_eq!(
        parse(r#"{"noop": []}"#).map(drop),
        Err(JlvmError::Malformed(MalformedReason::RemovedOperation(RemovedOp::Noop)))
    );
    assert_eq!(
        dilf4s_jlvm::Compiled::new(parse(r#"{"let": [[["a", 1], ["a", 2]], 0]}"#).unwrap_or_else(|e| panic!("{e}")))
            .map(drop),
        Err(JlvmError::Malformed(MalformedReason::DuplicateBinding))
    );
}

/// Cheap checks first (#298): a three-argument `<` or `<=` checks both pairs' kinds and widths, first pair first, before
/// it compares either; `int_to_bytes` checks the integer's kind and sign, then the width's kind and range, then the fit
/// from the integer's bit length, before it converts the integer. The order of refusals is the same as before.
#[test]
fn ordering_and_int_to_bytes_refuse_in_argument_order_before_their_work() {
    let lt = Site::JlvmOp(Op::Lt);
    let le = Site::JlvmOp(Op::Le);
    let ordering = |op, left, right| JlvmError::Type { op, reason: TypeReason::Ordering(left, right) };
    let too_wide = |op| JlvmError::Limit(LimitReason::NumberBits { op, max: 4096 });
    assert_eq!(run(r#"{"<": ["a", 1, {}]}"#), ordering(lt, ValueKind::Text, ValueKind::Int));
    assert_eq!(run(r#"{"<": [8e9999, 1, "a"]}"#), too_wide(Op::Lt));
    assert_eq!(run(r#"{"<": [1, 2, "a"]}"#), ordering(lt, ValueKind::Int, ValueKind::Text));
    assert_eq!(run(r#"{"<=": [1, 2, 8e9999]}"#), too_wide(Op::Le));
    assert_eq!(run(r#"{"<=": ["b", "a", 1]}"#), ordering(le, ValueKind::Text, ValueKind::Int));

    let to_bytes = Site::JlvmOp(Op::IntToBytes);
    let domain = |reason| JlvmError::Domain { op: to_bytes, reason };
    assert_eq!(run(r#"{"int_to_bytes": [-1, "w"]}"#), domain(DomainReason::NegativeInteger));
    assert_eq!(
        run(r#"{"int_to_bytes": [256, "w"]}"#),
        JlvmError::Type {
            op: to_bytes,
            reason: TypeReason::Expected { expected: &[ValueKind::Int], actual: ValueKind::Text, role: Role::Argument },
        }
    );
    assert_eq!(run(r#"{"int_to_bytes": [8e9999, 2000]}"#), too_wide(Op::IntToBytes));
    assert_eq!(run(r#"{"int_to_bytes": [256, 2000]}"#), domain(DomainReason::IntegerWidth(1024)));
    assert_eq!(run(r#"{"int_to_bytes": [256, 1]}"#), domain(DomainReason::IntegerDoesNotFit(1)));
    assert_eq!(run(r#"{"int_to_bytes": [65536, 2]}"#), domain(DomainReason::IntegerDoesNotFit(2)));
    for (source, bytes) in [
        (r#"{"int_to_bytes": [0, 0]}"#, &[][..]),
        (r#"{"int_to_bytes": [0, 2]}"#, &[0, 0][..]),
        (r#"{"int_to_bytes": [255, 1]}"#, &[0xff][..]),
        (r#"{"int_to_bytes": [65535, 3]}"#, &[0, 0xff, 0xff][..]),
    ] {
        assert_eq!(value(source), Value::bytes(bytes.to_vec()), "{source}");
    }
}

/// `slice` checks its array's kind, then its indices' kinds, before it copies only the elements it keeps; `missing`
/// checks every key's kind and shares the keys it returns.
#[test]
fn slice_and_missing_check_kinds_before_they_copy() {
    let slice = Site::JlvmOp(Op::Slice);
    let expected =
        |expected, actual, role| JlvmError::Type { op: slice, reason: TypeReason::Expected { expected, actual, role } };
    assert_eq!(run(r#"{"slice": [1, "a", "b"]}"#), expected(&[ValueKind::Array], ValueKind::Int, Role::Argument));
    assert_eq!(
        run(r#"{"slice": [[1, 2, 3], "a", "b"]}"#),
        expected(&[ValueKind::Int], ValueKind::Text, Role::Argument)
    );
    assert_eq!(run(r#"{"slice": [[1, 2, 3], 1, "b"]}"#), expected(&[ValueKind::Int], ValueKind::Text, Role::Argument));
    let ints = |xs: &[i64]| parse_value(&format!("{xs:?}")).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(value(r#"{"slice": [[1, 2, 3], 1]}"#), ints(&[2, 3]));
    assert_eq!(value(r#"{"slice": [[1, 2, 3], -2, -1]}"#), ints(&[2]));
    assert_eq!(value(r#"{"slice": [[1, 2, 3], 2, 1]}"#), ints(&[]));
    assert_eq!(
        run(r#"{"missing": ["a", 1]}"#),
        JlvmError::Type {
            op: Site::JlvmOp(Op::Missing),
            reason: TypeReason::Expected { expected: &[ValueKind::Text], actual: ValueKind::Int, role: Role::Key },
        }
    );
    assert_eq!(value(r#"{"missing": ["a", "b"]}"#), parse_value(r#"["a", "b"]"#).unwrap_or_else(|e| panic!("{e}")));
}

fn value(source: &str) -> Value {
    let program = parse(source).unwrap_or_else(|e| panic!("{source}: {e}"));
    let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
    jlvm.evaluate(&program, &Value::Null, &BTreeMap::new(), &Config::default())
        .result
        .unwrap_or_else(|e| panic!("{source}: refused with {e:?}"))
}

#[test]
fn a_crypto_refusal_keeps_its_cause_as_the_source() {
    let e = run(r#"{"ed25519_verify": [{"unhex": "0x01"}, {"unhex": "0x"}, {"unhex": "0x00"}]}"#);
    let JlvmError::Crypto { op, reason: CryptoReason::Refused { cause, role } } = &e else {
        panic!("not a refusal: {e:?}")
    };
    assert_eq!((*op, *role), (Site::JlvmOp(Op::Ed25519Verify), Role::Argument));
    let CryptoCause::Signing { error } = &**cause else { panic!("not a signing refusal: {cause:?}") };
    assert_eq!(
        *error,
        dilf4s_signing::CryptoError::InvalidEncoding {
            subject: dilf4s_signing::CryptoSubject::VerifyingKey { scheme: dilf4s_signing::SigningScheme::Ed25519 },
            reason: dilf4s_signing::CryptoEncodingReason::Width { expected: 32, actual: 1 },
        }
    );
    assert_eq!(e.cause(), Some(&**cause), "the normative cause is the refusal's");
    let source = e.source().unwrap_or_else(|| panic!("no source: {e:?}"));
    assert_eq!(
        source.downcast_ref::<dilf4s_signing::CryptoError>(),
        Some(error),
        "the source is the family's own error"
    );
}

/// An index fault keeps the index's own refusal as its source; its view names only the operation.
#[test]
fn an_index_fault_keeps_the_indexs_refusal_as_the_source() {
    let e = JlvmError::Malformed(MalformedReason::IndexFault(Op::Intersect, InvalidIndex));
    assert_eq!(
        e.view(),
        JlvmErrorView::Malformed { reason: views::JlvmMalformedReason::IndexFault { op: Op::Intersect } }
    );
    let source = e.source().unwrap_or_else(|| panic!("no source: {e:?}"));
    assert_eq!(source.downcast_ref::<InvalidIndex>(), Some(&InvalidIndex), "the source is the index's refusal");
}

/// A key its mode does not admit is the trie's `InvalidKey`, with the mode's bound and the key's length, about the
/// argument, as the reference's `KeyMode.path` refuses it.
#[test]
fn a_trie_key_the_mode_refuses_is_the_tries_typed_refusal() {
    let root = format!("0x{}", "00".repeat(32));
    let verify = |mode: &str| {
        run(&format!(
            r#"{{"trie_verify": [{{"object": {mode}}}, {{"unhex": "{root}"}}, {{"unhex": "0x0102"}}, null, null]}}"#
        ))
    };
    let refused = |reason| JlvmError::Crypto {
        op: Site::JlvmOp(Op::TrieVerify),
        reason: CryptoReason::Refused {
            cause: Box::new(CryptoCause::Trie { error: TrieError::InvalidKey { reason } }),
            role: Role::Argument,
        },
    };
    assert_eq!(verify(r#"{"fixed": 1}"#), refused(TrieKeyReason::FixedLength { bytes: 1, actual: 2 }));
    assert_eq!(verify(r#"{"fixed": 3}"#), refused(TrieKeyReason::FixedLength { bytes: 3, actual: 2 }));
    assert_eq!(verify(r#"{"variable": 1}"#), refused(TrieKeyReason::VariableLength { max_bytes: 1, actual: 2 }));
}

#[test]
fn a_computed_path_that_does_not_parse_is_its_path_refusal() {
    let e = run(r#"{"var": {"cat": ["a..b"]}}"#);
    let refusal = PathRefusal::EmptyPathSegment(Preview::of("a..b"));
    assert_eq!(e, JlvmError::Domain { op: Site::Var, reason: DomainReason::ComputedPath(refusal) });
    assert_eq!(
        e.view(),
        JlvmErrorView::Domain {
            op: Site::Var,
            reason: views::JlvmDomainReason::ComputedPath {
                refusal: views::JlvmPathRefusal::EmptyPathSegment { path: Preview::of("a..b") },
            },
        }
    );
    assert_eq!(
        run(r#"{"var": {"cat": ["$.a"]}}"#),
        JlvmError::Domain {
            op: Site::Var,
            reason: DomainReason::ComputedPath(PathRefusal::EmptyBindingName(Preview::of("$.a"))),
        }
    );
    // in a program's own text the same refusal is `Malformed`
    assert_eq!(
        parse(r#"{"var": "a..b"}"#).map(drop),
        Err(JlvmError::Malformed(MalformedReason::VarPath(PathRefusal::EmptyPathSegment(Preview::of("a..b")))))
    );
}

#[test]
fn a_gas_limit_past_the_largest_is_named_by_its_bit_length() {
    let max = GasLimit::MAX.0.value();
    let program = parse(r#"{"+": [1, 2]}"#).unwrap_or_else(|e| panic!("{e}"));
    let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
    // a Gas holds at most i64::MAX, so that is the widest limit a caller can ask for
    for (requested, bits) in [(max.saturating_add(1), 54), (i64::MAX.unsigned_abs(), 63)] {
        let config = Config { limit: GasLimit(Gas::new(requested)), schedule: GasSchedule::LATEST };
        let o = jlvm.evaluate(&program, &Value::Null, &BTreeMap::new(), &config);
        assert_eq!(o.result, Err(JlvmError::Limit(LimitReason::GasRange { bits, max })), "{requested}");
        assert_eq!(o.gas_used, Gas::ZERO, "{requested}: refused before anything is charged");
    }
    // a limit asked for as a u64 is named by its own bit length, before a Gas saturates it
    let two_to_63 = i64::MAX.unsigned_abs().saturating_add(1);
    for (requested, bits) in
        [(max.saturating_add(1), 54), (i64::MAX.unsigned_abs(), 63), (two_to_63, 64), (u64::MAX, 64)]
    {
        assert_eq!(GasLimit::requested(requested), Err(LimitReason::GasRange { bits, max }), "{requested}");
    }
    assert_eq!(GasLimit::requested(max), Ok(GasLimit::MAX));
    assert_eq!(GasLimit::requested(0), Ok(GasLimit(Gas::ZERO)));
}

/// A trusted tree head is a map of exactly `root` and `size` (else `TreeHead`), then its root a 32-byte digest (the
/// hash family's refusal, about `HeadRoot`), then its size a tree size (`TreeSize`), as the reference's `head` reads it.
#[test]
fn a_tree_head_is_read_as_the_reference_reads_it() {
    let digest = format!("0x{}", "00".repeat(32));
    let merkle = |head: &str| run(&format!(r#"{{"merkle_verify": [{{"object": {head}}}, 1, []]}}"#));
    let op = Site::JlvmOp(Op::MerkleVerify);
    let crypto = |reason| JlvmError::Crypto { op, reason };
    for head in [
        String::from("{}"),
        format!(r#"{{"root": {{"unhex": "{digest}"}}}}"#),
        format!(r#"{{"root": {{"unhex": "{digest}"}}, "size": 1, "x": 1}}"#),
        format!(r#"{{"root": {{"unhex": "{digest}"}}, "sizes": 1}}"#),
    ] {
        assert_eq!(merkle(&head), crypto(CryptoReason::TreeHead(TreeHead::Head)), "{head}");
    }
    assert_eq!(run(r#"{"merkle_verify": [1, 1, []]}"#), crypto(CryptoReason::TreeHead(TreeHead::Head)), "not a map");
    // the root first: a bad root and a bad size is the root's refusal
    assert_eq!(
        merkle(r#"{"root": {"unhex": "0x00"}, "size": -1}"#),
        crypto(CryptoReason::Refused {
            cause: Box::new(CryptoCause::Hash {
                error: HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: 32, actual: 1 },
            }),
            role: Role::HeadRoot(TreeHead::Head),
        })
    );
    assert_eq!(
        merkle(&format!(r#"{{"root": {{"unhex": "{digest}"}}, "size": -1}}"#)),
        crypto(CryptoReason::TreeSize(TreeHead::Head))
    );
    assert_eq!(
        run(&format!(
            r#"{{"merkle_consistency_verify": [{{"object": {{"root": {{"unhex": "{digest}"}}, "size": 1}}}}, 1, []]}}"#
        )),
        JlvmError::Crypto {
            op: Site::JlvmOp(Op::MerkleConsistencyVerify),
            reason: CryptoReason::TreeHead(TreeHead::NewHead),
        }
    );
    assert_eq!(
        crypto(CryptoReason::TreeSize(TreeHead::OldHead)).view(),
        JlvmErrorView::Crypto {
            op,
            reason: views::JlvmCryptoReason::TreeSize { head: TreeHead::OldHead },
            cause: None
        }
    );
}

/// A trie key mode whose width the trie refuses is `Domain`, holding the trie's own key reason with its bound, as the
/// reference's `KeyMode.fixedWidth` and `variableWidth` refuse it; an RFC 6962 leaf that is not bytes is `Type`.
#[test]
fn a_mode_width_is_the_tries_key_reason_and_an_rfc6962_leaf_is_bytes() {
    let root = format!("0x{}", "00".repeat(32));
    let mode = |m: &str| {
        run(&format!(
            r#"{{"trie_verify": [{{"object": {m}}}, {{"unhex": "{root}"}}, {{"unhex": "0x01"}}, null, null]}}"#
        ))
    };
    let op = Site::JlvmOp(Op::TrieVerify);
    let fixed = TrieKeyReason::FixedWidth { maximum: u64::from(dilf4s_jlvm::MAX_FIXED_KEY_BYTES) };
    let variable = TrieKeyReason::VariableWidth { maximum: u64::from(dilf4s_jlvm::MAX_VARIABLE_KEY_BYTES) };
    assert_eq!(mode(r#"{"fixed": 0}"#), JlvmError::Domain { op, reason: DomainReason::TrieMode(fixed.clone()) });
    assert_eq!(mode(r#"{"fixed": 1025}"#), JlvmError::Domain { op, reason: DomainReason::TrieMode(fixed.clone()) });
    assert_eq!(mode(r#"{"variable": -1}"#), JlvmError::Domain { op, reason: DomainReason::TrieMode(variable.clone()) });
    assert_eq!(mode(r#"{"fixed": 1, "variable": 1}"#), JlvmError::Domain { op, reason: DomainReason::TrieModeShape });
    assert_eq!(
        mode(r#"{"fixed": 0}"#).view(),
        JlvmErrorView::Domain { op, reason: views::JlvmDomainReason::TrieMode { reason: fixed } }
    );
    let head = format!(r#"{{"object": {{"root": {{"unhex": "{root}"}}, "size": 1}}}}"#);
    assert_eq!(
        run(&format!(r#"{{"merkle_verify": [{head}, "leaf", [], "rfc6962"]}}"#)),
        JlvmError::Type {
            op: Site::JlvmOp(Op::MerkleVerify),
            reason: TypeReason::Expected {
                expected: &[ValueKind::Bytes],
                actual: ValueKind::Text,
                role: Role::Rfc6962Leaf
            },
        }
    );
}

/// `pow`'s result past the number bound, checked before it is computed, is the operand bound's `NumberBits`.
#[test]
fn a_power_past_the_number_bound_is_number_bits() {
    assert_eq!(
        run(r#"{"pow": [{"-": [{"pow": [2, 999]}, 1]}, 999]}"#),
        JlvmError::Limit(LimitReason::NumberBits { op: Op::Pow, max: dilf4s_jlvm::MAX_NUMBER_BITS })
    );
}

/// A canonical form that is not a program is refused as its generated decoder refuses it, the path from the form's
/// root; the view keeps the path's first 16 steps and its whole depth.
#[test]
fn a_canonical_forms_decode_refusal_has_its_path_from_the_root() {
    let form = dilf4s_core::json::parse(r#"{"jlvm": 1, "expr": {"op": "+", "args": [{"lit": 1}, {"var": 2}]}}"#)
        .unwrap_or_else(|e| panic!("{e}"));
    let path = vec![
        CodecPathSegment::Key { key: Preview::of("expr") },
        CodecPathSegment::Key { key: Preview::of("args") },
        CodecPathSegment::Index { index: 1 },
        CodecPathSegment::Key { key: Preview::of("var") },
    ];
    let reason = DecodeReason::ExpectedType { expected: vec![ValueKind::Text], actual: ValueKind::Int };
    let e = from_canonical(&form).map(drop).unwrap_err();
    assert_eq!(
        e,
        JlvmError::Malformed(MalformedReason::Decode(DecodeFailure { path: path.clone(), reason: reason.clone() }))
    );
    assert_eq!(
        e.view(),
        JlvmErrorView::Malformed { reason: views::JlvmMalformedReason::Decode { reason, path, depth: 4 } }
    );
    let wrong_version = dilf4s_core::json::parse(r#"{"jlvm": 2, "expr": {}}"#).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        from_canonical(&wrong_version).map(drop),
        Err(JlvmError::Malformed(MalformedReason::Decode(DecodeFailure {
            path: vec![CodecPathSegment::Key { key: Preview::of("jlvm") }],
            reason: DecodeReason::IntegerLiteral {
                expected: IntegerBound::Exact { value: dilf4s_core::BigInt::from(1) },
                negative: false,
                actual_bits: 2,
            },
        })))
    );
    let deep = (0..20).fold(String::from(r#"{"var": 1}"#), |x, _| format!(r#"{{"arr": [{x}]}}"#));
    let deep = dilf4s_core::json::parse(&format!(r#"{{"jlvm": 1, "expr": {deep}}}"#)).unwrap_or_else(|e| panic!("{e}"));
    let JlvmErrorView::Malformed { reason: views::JlvmMalformedReason::Decode { path, depth, .. } } =
        from_canonical(&deep).map(drop).unwrap_err().view()
    else {
        panic!("not a decode refusal")
    };
    assert_eq!((path.len(), depth), (16, 42), "1 + 2 per array + 1 steps, the first 16 kept");
}
#[test]
fn pmt_verify_refuses_its_depth_and_path_length_with_scalas_roles() {
    let zero = format!("0x{}", "00".repeat(32));
    let pmt = |rest: &str| run(&format!(r#"{{"pmt_verify": ["{zero}", "{zero}", 0, ["{zero}"]{rest}]}}"#));
    let op = Site::JlvmOp(Op::PmtVerify);
    let refused = |error, role| JlvmError::Crypto {
        op,
        reason: CryptoReason::Refused { cause: Box::new(CryptoCause::PoseidonMerkle { error }), role },
    };
    assert_eq!(pmt(""), JlvmError::Arity { op, expected: ArgumentCount::Exactly(5), actual: 4 });
    assert_eq!(pmt(", 1, 1"), JlvmError::Arity { op, expected: ArgumentCount::Exactly(5), actual: 6 });
    assert_eq!(
        pmt(r#", "1""#),
        JlvmError::Type {
            op,
            reason: TypeReason::Expected { expected: &[ValueKind::Int], actual: ValueKind::Text, role: Role::Depth },
        }
    );
    assert_eq!(pmt(", 0"), refused(PoseidonMerkleError::Depth { negative: false, depth_bits: 0 }, Role::Depth));
    assert_eq!(pmt(", 257"), refused(PoseidonMerkleError::Depth { negative: false, depth_bits: 9 }, Role::Depth));
    // by sign and magnitude's bit length (conformance.md section 8): -1 has 1 bit, -2^k has k + 1
    assert_eq!(pmt(", -1"), refused(PoseidonMerkleError::Depth { negative: true, depth_bits: 1 }, Role::Depth));
    assert_eq!(pmt(", -256"), refused(PoseidonMerkleError::Depth { negative: true, depth_bits: 9 }, Role::Depth));
    // a depth of any size is named by its sign and bit length, never saturated: 2^100 and -2^100
    let two_100 = "1267650600228229401496703205376";
    assert_eq!(
        pmt(&format!(", {two_100}")),
        refused(PoseidonMerkleError::Depth { negative: false, depth_bits: 101 }, Role::Depth)
    );
    assert_eq!(
        pmt(&format!(", -{two_100}")),
        refused(PoseidonMerkleError::Depth { negative: true, depth_bits: 101 }, Role::Depth)
    );
    assert_eq!(
        pmt(", 2"),
        refused(PoseidonMerkleError::DepthMismatch { expected: 2, actual: 1 }, Role::Siblings),
        "the program's depth is expected, the path's length is actual"
    );
}

#[test]
fn pmt_verify_refuses_the_index_against_the_depth_before_any_sibling_is_read() {
    let (one, two) = (format!("0x{}01", "00".repeat(31)), format!("0x{}02", "00".repeat(31)));
    let not_below_r = r#""0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001""#;
    let pmt = |index: &str, sibling: &str| {
        run(&format!(r#"{{"pmt_verify": ["{one}", "{one}", {index}, [{sibling}, "{two}"], 2]}}"#))
    };
    let op = Site::JlvmOp(Op::PmtVerify);
    let position = |negative, position_bits| JlvmError::Crypto {
        op,
        reason: CryptoReason::Refused {
            cause: Box::new(CryptoCause::PoseidonMerkle {
                error: PoseidonMerkleError::Position { negative, position_bits, depth: 2 },
            }),
            role: Role::Index,
        },
    };
    for sibling in [not_below_r, r#""x""#] {
        assert_eq!(pmt("4", sibling), position(false, 3), "4 is outside [0, 4), before {sibling}");
        assert_eq!(pmt("-1", sibling), position(true, 1), "-1 is outside [0, 4), before {sibling}");
        assert_eq!(pmt("-4", sibling), position(true, 3), "-4 is outside [0, 4), before {sibling}");
    }
    // within [0, 2^depth) the index passes, and the sibling is refused by its own fault
    assert_eq!(
        pmt("3", not_below_r),
        JlvmError::Crypto {
            op,
            reason: CryptoReason::Refused {
                cause: Box::new(CryptoCause::Poseidon {
                    error: PoseidonError::NonCanonical { negative: false, bits: 254 }
                }),
                role: Role::Sibling(0),
            },
        }
    );
    assert_eq!(
        pmt("0", r#""x""#),
        JlvmError::Type {
            op,
            reason: TypeReason::Expected {
                expected: &[ValueKind::Bytes],
                actual: ValueKind::Text,
                role: Role::Sibling(0)
            },
        }
    );
}

#[test]
fn a_non_terminating_rational_keeps_its_sizes_and_the_renderer_refusal() {
    assert_eq!(
        run(r#"{"cat": [{"/": [1, 3]}]}"#),
        JlvmError::Arithmetic {
            op: Site::JlvmOp(Op::Cat),
            reason: ArithmeticReason::NonTerminatingDecimal {
                negative: false,
                numerator_bits: 1,
                denominator_bits: 2,
                cause: NotJson::NonTerminatingRational,
            },
        }
    );
}

/// The view holds every normative field, each reason typed, and no text: it drops what is informative (the gas an
/// evaluation would have needed, a non-terminating decimal's renderer refusal) and names a value encoder's bound.
#[test]
fn the_view_projects_each_kind_onto_its_typed_reason() {
    let max = GasLimit::MAX.0.value();
    let cases: Vec<(JlvmError, JlvmErrorView)> = vec![
        (
            run(r#"{"upper": [1]}"#),
            JlvmErrorView::Type {
                op: Site::JlvmOp(Op::Upper),
                reason: views::JlvmTypeReason::Expected {
                    expected: vec![ValueKind::Text],
                    actual: ValueKind::Int,
                    role: views::JlvmRole::Argument,
                },
            },
        ),
        (
            run(r#"{"upper": [1, 2]}"#),
            JlvmErrorView::Arity {
                op: Site::JlvmOp(Op::Upper),
                expected: views::JlvmArgumentCount::Exactly { count: 1 },
                actual: 2,
            },
        ),
        (
            run(r#"{"cat": [{"/": [1, 3]}]}"#),
            JlvmErrorView::Arithmetic {
                op: Site::JlvmOp(Op::Cat),
                reason: views::JlvmArithmeticReason::NonTerminatingDecimal {
                    negative: false,
                    numerator_bits: 1,
                    denominator_bits: 2,
                },
            },
        ),
        (
            run(r#"{"cat": [{"/": [-1, 3]}]}"#),
            JlvmErrorView::Arithmetic {
                op: Site::JlvmOp(Op::Cat),
                reason: views::JlvmArithmeticReason::NonTerminatingDecimal {
                    negative: true,
                    numerator_bits: 1,
                    denominator_bits: 2,
                },
            },
        ),
        (
            run(r#"{"cat": [{"/": [-4, 3]}]}"#),
            JlvmErrorView::Arithmetic {
                op: Site::JlvmOp(Op::Cat),
                reason: views::JlvmArithmeticReason::NonTerminatingDecimal {
                    negative: true,
                    numerator_bits: 3,
                    denominator_bits: 2,
                },
            },
        ),
        (JlvmError::OutOfGas { required: 10, available: 7 }, JlvmErrorView::OutOfGas { available: 7 }),
        (
            JlvmError::Limit(LimitReason::GasRange { bits: 54, max }),
            JlvmErrorView::Limit { reason: views::JlvmLimitReason::GasRange { bits: 54, max } },
        ),
        (
            JlvmError::Limit(LimitReason::NegativeGas),
            JlvmErrorView::Limit { reason: views::JlvmLimitReason::NegativeGas },
        ),
        (
            JlvmError::Limit(LimitReason::ValueEncoding { op: Op::Unique, cause: TooLarge { limit: 7 } }),
            JlvmErrorView::Limit { reason: views::JlvmLimitReason::ValueEncoding { op: Op::Unique, max: 7 } },
        ),
        (
            JlvmError::Limit(LimitReason::ValueWeight { at: Construct::ArrayLiteral, max: 3 }),
            JlvmErrorView::Limit {
                reason: views::JlvmLimitReason::ValueWeight { construct: views::JlvmConstruct::ArrayLiteral, max: 3 },
            },
        ),
        (
            JlvmError::Malformed(MalformedReason::IndexFault(Op::Unique, InvalidIndex)),
            JlvmErrorView::Malformed { reason: views::JlvmMalformedReason::IndexFault { op: Op::Unique } },
        ),
        (
            parse(r#"["mpt_verify"]"#).map(drop).unwrap_err(),
            JlvmErrorView::Malformed {
                reason: views::JlvmMalformedReason::ArrayCall {
                    call: views::JlvmCallName::Removed { op: views::JlvmRemovedOp::MptVerify },
                },
            },
        ),
        (
            run(r#"{"bn254_pairing": [[[1]]]}"#),
            JlvmErrorView::Crypto {
                op: Site::JlvmOp(Op::Bn254Pairing),
                reason: views::JlvmCryptoReason::PairWidth { index: 0, actual: 1 },
                cause: None,
            },
        ),
    ];
    for (e, view) in cases {
        assert_eq!(e.view(), view, "{e:?}");
        assert_eq!(e.view().kind(), e.kind(), "{e:?}: the view keeps the kind");
    }
}

/// A Crypto refusal's view holds the family's whole typed refusal as its cause, and the role as its reason.
#[test]
fn a_crypto_refusals_view_holds_the_cause_and_the_role() {
    let e = run(r#"{"ed25519_verify": [{"unhex": "0x01"}, {"unhex": "0x"}, {"unhex": "0x00"}]}"#);
    let cause = e.cause().cloned();
    assert!(cause.is_some(), "a refusal has its cause");
    assert_eq!(
        e.view(),
        JlvmErrorView::Crypto {
            op: Site::JlvmOp(Op::Ed25519Verify),
            reason: views::JlvmCryptoReason::Refused { role: views::JlvmRole::Argument },
            cause,
        }
    );
}

/// A program's identity is `taggedHash(PROGRAM_TAG, its canonical CBOR)`, the tag a domain tag of the grammar.
#[test]
fn a_programs_identity_is_the_tagged_hash_of_its_encoding() {
    let p = parse(r#"{"+": [1, {"var": "x"}]}"#).unwrap_or_else(|e| panic!("{e}"));
    let tag = DomainTag::new(dilf4s_jlvm::PROGRAM_TAG).unwrap_or_else(|e| panic!("{e}"));
    let bytes = p.encode().unwrap_or_else(|e| panic!("{e}"));
    for h in [HashAlgorithm::Sha256, HashAlgorithm::Blake2b256] {
        assert_eq!(p.id(h), Ok(h.tagged_hash(&tag, &bytes)), "{h:?}");
    }
}
