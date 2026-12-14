#!/usr/bin/env python3
"""Line citations in the repository's tracked Markdown: check them, and carry them through a diff.

A citation is a code span holding a path and lines, `path:N`, `path:N-M` or `path:N-M, K`. A bare `:N` continues the
path last cited in its scope: a table cell, or a prose paragraph or list item. Paths may use `parity.md`'s shorthand:
`rs/` is `lang/rust/`, `ts/` is `lang/ts/packages/`, and `[lang/scala/]<module>/m/` or `/t/` is the module's
`src/main/scala/xyz/kd5ujc/<module>/` or `src/test/...`. Otherwise a path is taken from the repository root, then
from the citing document's directory and each directory above it, and a bare file name is the one tracked file of
that name. A citation of code outside the repository is listed in EXTERNAL, exactly, and is never resolved.

  check          every cited file exists, every cited line is in it, and each cited span starts on code: not on a
                 blank line, a comment, an attribute or a line of punctuation alone.
  follow <base>  carries each citation through the diff from <base>, the commit the change merges onto (`git merge-base
                 HEAD origin/<target>`), to the working tree. A citation on a line the diff did not touch, only moved,
                 or changed only in other citations' numbers, is carried through its file's diff, and --fix rewrites it
                 where its lines only moved. One on a line the diff edited is carried when one base citation there alone
                 means the same, and is never rewritten. Every citation is checked as `check` checks it; one the diff
                 wrote is only checked. It fails only where it knows a citation is wrong, and warns where it cannot
                 tell, naming what it found. A cited line's copy is the line its exact text is on now, when the diff
                 removed the line: the one line of its hunk with that text, or the line with it when the text is on one
                 line of its file at the base and one now. A copy may hold the same code moved or other code, so it is
                 named and --fix never takes it. It fails where: its lines moved; a cited line was removed, or rewritten
                 into lines none of which, alone or joined with the lines after it, is like it (the error names its copy
                 at another number); a cited line changed and its place is known elsewhere; a range's ends moved while
                 lines inside it changed; some of its lines, or a range's end, moved while the rest have a warning
                 below, which the error names too; its file was deleted or moved. It warns where: a cited line was
                 edited in place, or rewritten with the lines around it into lines like it (split by a formatter, say),
                 naming its copy, where it may have moved; a cited line was removed and its text written again at its
                 own number; a cited line was removed or rewritten and the search for a line like it ran out before
                 telling whether one remains; a range changed inside with its ends in place; any of the errors above is
                 on a new row, unlike the line it replaced, which may mean the new line; and a citation failed `check`
                 at the base, which is not carried, only checked as written. --fix re-points what only moved of a
                 citation part of which has a warning, and puts the rest: a range's end its hunk wrote again once,
                 there; another on the lines most like it, grown from the line or run like it nearest its place in its
                 hunk, its copy aside, on the first of them, or for a range's last end the last; else where the lines
                 before it there put it. Cited lines joined into one are written once, and a line written again at its
                 own number keeps its number. The warning then stands for the citation as rewritten, or renumbered so by
                 hand; renumbered otherwise, the citation is one the change edited, only checked. One that keeps its
                 numbers while the lines it named moved reads as moved; to mean what is now at those numbers, write its
                 path another way.
  races <base>   for each merge commit from <base> to HEAD, the citations one side of it wrote since the sides forked
                 that the merge's other sides made wrong, or may have, as follow judges them, and that are so still in
                 the working tree. At a pull request's merge commit, with <base> its first parent, only the pull
                 request's side counts, as `follow` carries the target's: a branch merely behind its target is never
                 failed for the target's changes.

Known limits. Git pairs lines by their text: a cited line that is not unique in its hunk and its file (a lone `}`, a
repeated `return out;`) is carried only when the diff leaves it untouched, and may read as deleted when the diff removes
it and writes it again, even at its own number; the diff may leave an identical line untouched in its place; a short
line edited a little may read as replaced, or a different short line as an edit of it. In a hunk that writes more than
65 lines, the pieces of a split cited line are looked for within 64 lines of its place, scaled to the hunk, and one
split farther away reads as deleted; a long cited line among many short new lines may run out the search's budget, a
warning. A cited line edited and moved to another hunk is judged by the lines left in its own. Where follow is wrong
that a cited line was deleted or moved, write the citation's path another way: that makes it a new citation, checked as
written. A citation a change writes is checked as written, not carried: a later commit of the same change that moves its
line, with no merge between them, is not seen. A warning fails nothing, and nothing records that someone looked at it. A
squash or rebase landing has one parent: it is checked only by its pull request's run, against the target as it was
then.

usage: citations.py check | citations.py follow <base> [--fix] | citations.py races <base> | citations.py --selftest
"""
import contextlib
import dataclasses
import difflib
import enum
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import ClassVar


# ---------------------------------------------------------------------------------------------------------------------
# Failures of the tool itself

class ToolFailure(Exception):
    pass


@dataclass(frozen=True)
class GitFailed(ToolFailure):
    command: tuple[str, ...]
    status: int
    stderr: bytes


@dataclass(frozen=True)
class UnknownRevision(ToolFailure):
    revision: str
    cause: GitFailed


@dataclass(frozen=True)
class UnexpectedStatus(ToolFailure):
    """A `git diff --name-status` letter this tool has no rule for."""
    letter: str
    path: str


@dataclass(frozen=True)
class NonUtf8Path(ToolFailure):
    """A path git lists that is not UTF-8, which no citation can name."""
    raw: bytes
    cause: UnicodeDecodeError


@dataclass(frozen=True)
class NonUtf8Document(ToolFailure):
    path: str
    cause: UnicodeDecodeError


@dataclass(frozen=True)
class MissingBlob(ToolFailure):
    """A file `git cat-file` does not find at a revision whose tree lists it."""
    revision: str
    path: str
    reply: bytes


@dataclass(frozen=True)
class Usage(ToolFailure):
    args: tuple[str, ...]


def git(root, *args, ok=(0,)):
    command = ('git', '-C', root) + args
    run = subprocess.run(command, capture_output=True)
    if run.returncode not in ok:
        raise GitFailed(command, run.returncode, run.stderr)
    return run.stdout


def paths_of(raw):
    """NUL-separated paths from git, each UTF-8."""
    paths = []
    for p in raw.split(b'\0'):
        if p:
            try:
                paths.append(p.decode('utf-8'))
            except UnicodeDecodeError as cause:
                raise NonUtf8Path(p, cause) from cause
    return paths


# ---------------------------------------------------------------------------------------------------------------------
# Parsing

@dataclass(frozen=True)
class Span:
    first: int
    last: int

    def render(self):
        return str(self.first) if self.first == self.last else f'{self.first}-{self.last}'


def render_spans(spans):
    return ', '.join(s.render() for s in spans)


@dataclass(frozen=True)
class Citation:
    doc: str
    line: int          # 1-based line of the document
    start: int         # the token's columns inside its backticks: line[start:end] is its text
    end: int
    path: str | None       # the path as written, or None for a bare continuation
    inherited: str | None  # for a bare continuation, the path in force in its scope (None if there is none)
    spans: tuple[Span, ...]

    @property
    def text(self):
        return f'{self.path or ""}:{render_spans(self.spans)}'

    @property
    def effective(self):
        return self.path if self.path is not None else self.inherited

    @property
    def key(self):
        """What the citation means as written: its path in force and its lines."""
        return self.effective, self.spans

    @property
    def place(self):
        """Where the citation is written."""
        return self.doc, self.line, self.start

    def where(self):
        return f'{self.doc}:{self.line}: `{self.text}`'


@dataclass(frozen=True)
class External:
    """A citation of code outside the repository: the document citing it, its path as written, and its lines."""
    doc: str
    path: str
    spans: tuple[Span, ...]

    @property
    def text(self):
        return f'{self.path}:{render_spans(self.spans)}'


# Each is cited exactly once.
EXTERNAL = (
    External('lang/rust/zk/README.md', 'edwards.rs', (Span(252, 352),)),
    External('lang/rust/zk/README.md', 'edwards.rs', (Span(247, 248),)),
    External('lang/rust/zk/README.md', 'ecdsa/projective.rs', (Span(137, 169),)),
    External('lang/rust/zk/README.md', 'recovery.rs', (Span(320, 320),)),
    External('lang/rust/zk/README.md', 'recovery.rs', (Span(322, 331),)),
    External('lang/rust/zk/README.md', 'arith.rs', (Span(202, 220),)),
    External('lang/rust/zk/README.md', 'fp2.rs', (Span(238, 251), Span(703, 703))),
    External('lang/rust/zk/README.md', 'state.rs', (Span(51, 61),)),
)
assert len(set(EXTERNAL)) == len(EXTERNAL), 'an EXTERNAL entry is listed twice'
EXTERNAL_BY_KEY = {(e.doc, e.path, e.spans): e for e in EXTERNAL}

PREFIXES = (('rs/', 'lang/rust/'), ('ts/', 'lang/ts/packages/'))
SCALA = re.compile(r'(?:lang/scala/)?([a-z][a-z0-9-]*)/([mt])/(.+)')
SCALA_ROOTS = {'m': 'main', 't': 'test'}

SPANS = r'\d+(?:-\d+)?(?:, \d+(?:-\d+)?)*'
TOKEN = re.compile(r'`(?:([A-Za-z0-9_./-]*[A-Za-z0-9_-]\.[A-Za-z][A-Za-z0-9]*)|)(:(' + SPANS + r'))`')
FENCE = re.compile(r' {0,3}(`{3,}|~{3,})')
CLOSING_FENCE = re.compile(r' {0,3}(`{3,}|~{3,})[ \t]*')
INDENTED = re.compile(r'(?: {4}|\t)')
LIST_ITEM = re.compile(r'\s*(?:[-*+]|\d+[.)])(?:\s|$)')
HEADING = re.compile(r' {0,3}#{1,6}(?:[ \t]|$)')
CELL_BAR = re.compile(r'(?<!\\)\|')
HUNK = re.compile(rb'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', re.M)


def spans_of(text):
    spans = []
    for part in text.split(', '):
        first, _, last = part.partition('-')
        spans.append(Span(int(first), int(last or first)))
    return tuple(spans)


class Block(enum.Enum):
    """What the parser is inside."""
    TEXT = enum.auto()
    FENCED = enum.auto()     # a ``` or ~~~ fence, closed by a fence of its character at least as long
    INDENTED = enum.auto()   # an indented code block: four spaces in, after a blank line, outside a list


def parse(doc, text):
    """Every citation in a document, in order, with the path a bare `:N` continues."""
    citations = []
    block, fence = Block.TEXT, None
    after_blank, in_list = True, False
    scope = None  # the path in force in the current prose block
    for number, raw in enumerate(text.split('\n'), 1):
        line = raw[:-1] if raw.endswith('\r') else raw
        if block == Block.FENCED:
            closing = CLOSING_FENCE.fullmatch(line)
            if closing and closing.group(1)[0] == fence[0] and len(closing.group(1)) >= len(fence):
                block, after_blank = Block.TEXT, True
            continue
        blank = not line.strip()
        if block == Block.INDENTED:
            if blank or INDENTED.match(line):
                continue
            block = Block.TEXT
        opening = FENCE.match(line)
        if opening:
            block, fence, scope = Block.FENCED, opening.group(1), None
            continue
        if blank:
            scope, after_blank = None, True
            continue
        if after_blank and not in_list and INDENTED.match(line):
            block, scope = Block.INDENTED, None
            continue
        paragraph_start, after_blank = after_blank, False
        if HEADING.match(line):
            scope, in_list = None, False
            continue
        if LIST_ITEM.match(line):
            scope, in_list = None, True
        elif paragraph_start and not line[:1].isspace():
            in_list = False
        if line.lstrip().startswith('|'):
            scope = None
            cells, offset = [], 0
            for bar in CELL_BAR.finditer(line):
                cells.append((offset, bar.start()))
                offset = bar.end()
            cells.append((offset, len(line)))
            for begin, end in cells:
                cell_path = None
                for m in TOKEN.finditer(line, begin, end):
                    cell_path = add(citations, doc, number, m, cell_path)
            continue
        for m in TOKEN.finditer(line):
            scope = add(citations, doc, number, m, scope)
    return citations


def add(citations, doc, number, m, in_force):
    path = m.group(1)
    citations.append(Citation(doc, number, m.start() + 1, m.end() - 1, path, None if path else in_force,
                              spans_of(m.group(3))))
    return path or in_force


# ---------------------------------------------------------------------------------------------------------------------
# Trees: the files of a revision, or of the working tree

class Tree:
    def __init__(self, files):
        self.files = frozenset(files)
        self.by_name = {}
        for f in self.files:
            self.by_name.setdefault(f.rsplit('/', 1)[-1], []).append(f)
        self.kinds = {}
        self.parsed = {}

    def read(self, path):
        raw = self.bytes(path)
        try:
            return raw.decode('utf-8')
        except UnicodeDecodeError as cause:
            raise NonUtf8Document(path, cause) from cause

    def lines(self, path):
        """A file's lines, decoded for reading only, without their line endings."""
        data = self.bytes(path)
        lines = data.split(b'\n')
        if data.endswith(b'\n') or not data:
            lines.pop()
        return [line.rstrip(b'\r').decode('utf-8', 'replace') for line in lines]

    def line_count(self, path):
        return len(self.line_kinds(path))

    def line_kinds(self, path):
        if path not in self.kinds:
            self.kinds[path] = line_kinds(path, self.lines(path))
        return self.kinds[path]

    def citations(self, doc):
        """A document's text and its citations."""
        if doc not in self.parsed:
            text = self.read(doc)
            self.parsed[doc] = text, parse(doc, text)
        return self.parsed[doc]


class WorkTree(Tree):
    def __init__(self, root):
        listed = paths_of(git(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'))
        super().__init__(p for p in listed if os.path.isfile(os.path.join(root, p)))
        self.root = root

    def bytes(self, path):
        with open(os.path.join(self.root, path), 'rb') as f:
            return f.read()


class RevTree(Tree):
    """A commit's files. What is read from a file is kept by its blob, for every tree of the run that has it."""

    def __init__(self, commits, revision):
        blobs = {}
        for entry in git(commits.root, 'ls-tree', '-r', '-z', revision).split(b'\0'):
            if entry:
                meta, _, raw = entry.partition(b'\t')
                blobs[paths_of(raw)[0]] = meta.split()[2].decode()
        super().__init__(blobs)
        self.commits = commits
        self.revision = revision
        self.blobs = blobs

    def bytes(self, path):
        return self.commits.read(self.blobs[path], self.revision, path)

    def line_kinds(self, path):
        return self.commits.kept(('kinds', path, self.blobs[path]), lambda: line_kinds(path, self.lines(path)))

    def citations(self, doc):
        def read():
            text = self.read(doc)
            return text, parse(doc, text)
        return self.commits.kept(('citations', doc, self.blobs[doc]), read)


class Commits:
    """
    The commits a run reads, and its working tree: each tree listed once, every file read through one
    `git cat-file --batch`, and each file's line kinds and each document's citations worked out once per blob.
    """

    def __init__(self, root):
        self.root = root
        self.trees = {}
        self.work = []
        self.found = {}
        self.batch = subprocess.Popen(('git', '-C', root, 'cat-file', '--batch', '-z'), stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE)

    def __enter__(self):
        return self

    def __exit__(self, *failure):
        self.batch.stdin.close()
        self.batch.stdout.close()
        self.batch.wait()

    def tree(self, revision):
        if revision not in self.trees:
            self.trees[revision] = RevTree(self, revision)
        return self.trees[revision]

    def worktree(self):
        if not self.work:
            self.work.append(WorkTree(self.root))
        return self.work[0]

    def kept(self, key, work):
        if key not in self.found:
            self.found[key] = work()
        return self.found[key]

    def read(self, blob, revision, path):
        self.batch.stdin.write(blob.encode() + b'\0')
        self.batch.stdin.flush()
        reply = self.batch.stdout.readline()
        fields = reply.split()
        if len(fields) != 3 or fields[1] != b'blob':
            raise MissingBlob(revision, path, reply)
        data = self.batch.stdout.read(int(fields[2]))
        self.batch.stdout.read(1)
        return data


# ---------------------------------------------------------------------------------------------------------------------
# What a cited line is

class LineKind(enum.Enum):
    CODE = enum.auto()
    BLANK = enum.auto()
    COMMENT = enum.auto()
    ATTRIBUTE = enum.auto()     # `#[...]`, `@Annotation`, a decorator
    PUNCTUATION = enum.auto()   # no letter or digit: a brace, a bracket, `)`, `});`


class Syntax(enum.Enum):
    """The comment syntax of a cited file, by its extension."""
    SLASHES = enum.auto()   # `//` and `/* */`
    HASH = enum.auto()      # `#`
    SEMICOLON = enum.auto()  # `;` (CDDL)
    DASHES = enum.auto()    # `--` and `/- -/` (Lean)
    MARKDOWN = enum.auto()  # `<!-- -->`
    NONE = enum.auto()


SYNTAX = {
    **{e: Syntax.SLASHES for e in ('.scala', '.sbt', '.java', '.rs', '.ts', '.js', '.mjs', '.cjs', '.go', '.kt',
                                   '.c', '.h', '.cpp', '.proto')},
    **{e: Syntax.HASH for e in ('.py', '.pyi', '.toml', '.yaml', '.yml', '.sh', '.cfg', '.ini')},
    '.cddl': Syntax.SEMICOLON, '.lean': Syntax.DASHES, '.md': Syntax.MARKDOWN,
}
BLOCK_COMMENTS = {Syntax.SLASHES: ('/*', '*/'), Syntax.DASHES: ('/-', '-/'), Syntax.MARKDOWN: ('<!--', '-->')}
LINE_COMMENTS = {Syntax.SLASHES: '//', Syntax.HASH: '#', Syntax.SEMICOLON: ';', Syntax.DASHES: '--'}
ANNOTATION_LINE = re.compile(r'@[A-Za-z_][\w.]*(?:\(.*\))?')


def line_kinds(path, lines):
    """Each line's kind, block comments read from the top of the file."""
    syntax = SYNTAX.get(os.path.splitext(path)[1], Syntax.NONE)
    opening, closing = BLOCK_COMMENTS.get(syntax, (None, None))
    comment = LINE_COMMENTS.get(syntax)
    kinds, in_block = [], False
    for line in lines:
        s = line.strip()
        if in_block:
            kinds.append(LineKind.COMMENT)
            in_block = closing not in s
        elif not s:
            kinds.append(LineKind.BLANK)
        elif comment is not None and s.startswith(comment):
            kinds.append(LineKind.COMMENT)
        elif opening is not None and s.startswith(opening):
            kinds.append(LineKind.COMMENT)
            in_block = closing not in s[len(opening):]
        elif syntax == Syntax.MARKDOWN:
            kinds.append(LineKind.CODE)
        elif path.endswith('.rs') and s.startswith(('#[', '#![')):
            kinds.append(LineKind.ATTRIBUTE)
        elif ANNOTATION_LINE.fullmatch(s):
            kinds.append(LineKind.ATTRIBUTE)
        elif not any(ch.isalnum() for ch in s):
            kinds.append(LineKind.PUNCTUATION)
        else:
            kinds.append(LineKind.CODE)
    return kinds


# ---------------------------------------------------------------------------------------------------------------------
# Resolution

class Rule(enum.Enum):
    """How a cited path was found."""
    SHORTHAND = enum.auto()   # rs/, ts/ or a Scala module's m/ or t/
    ROOT = enum.auto()        # from the repository root
    ANCESTOR = enum.auto()    # from the citing document's directory or one above it
    FILE_NAME = enum.auto()   # the one tracked file of that name


class Unresolved(enum.Enum):
    NO_PATH = enum.auto()     # a bare `:N` with no path in force
    MISSING = enum.auto()     # no rule finds the file
    AMBIGUOUS = enum.auto()   # a bare file name that several tracked files have


@dataclass(frozen=True)
class Resolved:
    path: str
    rule: Rule


@dataclass(frozen=True)
class NotResolved:
    reason: Unresolved
    candidates: tuple[str, ...]  # for AMBIGUOUS, the tracked files of that name


def expand(raw):
    for short, full in PREFIXES:
        if raw.startswith(short):
            return full + raw[len(short):]
    m = SCALA.fullmatch(raw)
    if m:
        module, root, rest = m.groups()
        return f'lang/scala/{module}/src/{SCALA_ROOTS[root]}/scala/xyz/kd5ujc/{module}/{rest}'
    return None


def resolve(tree, doc, raw):
    if raw is None:
        return NotResolved(Unresolved.NO_PATH, ())
    expanded = expand(raw)
    if expanded is not None and expanded in tree.files:
        return Resolved(expanded, Rule.SHORTHAND)
    if raw in tree.files:
        return Resolved(raw, Rule.ROOT)
    directory = os.path.dirname(doc)
    while directory:
        candidate = os.path.normpath(os.path.join(directory, raw))
        if candidate in tree.files:
            return Resolved(candidate, Rule.ANCESTOR)
        directory = os.path.dirname(directory)
    if '/' not in raw:
        named = sorted(tree.by_name.get(raw, ()))
        if len(named) == 1:
            return Resolved(named[0], Rule.FILE_NAME)
        if named:
            return NotResolved(Unresolved.AMBIGUOUS, tuple(named))
    return NotResolved(Unresolved.MISSING, ())


def external(citation):
    """The EXTERNAL entry a citation is, if it is one."""
    return EXTERNAL_BY_KEY.get((citation.doc, citation.effective, citation.spans))


# ---------------------------------------------------------------------------------------------------------------------
# check

class Check(enum.Enum):
    IN_RANGE = enum.auto()
    EXTERNAL = enum.auto()
    ORPHAN = enum.auto()             # a bare `:N` with no path before it in its scope
    MISSING_FILE = enum.auto()
    AMBIGUOUS_NAME = enum.auto()
    REVERSED_SPAN = enum.auto()      # N-M with M < N
    PAST_END = enum.auto()           # a line 0 or past the file's last line
    NOT_CODE = enum.auto()           # a span starts on a blank line, a comment, an attribute or punctuation alone
    REPEATED_EXTERNAL = enum.auto()  # an EXTERNAL entry cited a second time
    UNUSED_EXTERNAL = enum.auto()    # an EXTERNAL entry no document cites


CHECK_FAILS = {
    Check.IN_RANGE: False, Check.EXTERNAL: False, Check.ORPHAN: True, Check.MISSING_FILE: True,
    Check.AMBIGUOUS_NAME: True, Check.REVERSED_SPAN: True, Check.PAST_END: True, Check.NOT_CODE: True,
    Check.REPEATED_EXTERNAL: True, Check.UNUSED_EXTERNAL: True,
}
assert set(CHECK_FAILS) == set(Check)


@dataclass(frozen=True)
class InRange:
    outcome: ClassVar[Check] = Check.IN_RANGE
    citation: Citation
    path: str


@dataclass(frozen=True)
class OutsideRepository:
    outcome: ClassVar[Check] = Check.EXTERNAL
    citation: Citation
    entry: External


@dataclass(frozen=True)
class Orphan:
    outcome: ClassVar[Check] = Check.ORPHAN
    citation: Citation


@dataclass(frozen=True)
class MissingFile:
    outcome: ClassVar[Check] = Check.MISSING_FILE
    citation: Citation


@dataclass(frozen=True)
class AmbiguousName:
    outcome: ClassVar[Check] = Check.AMBIGUOUS_NAME
    citation: Citation
    candidates: tuple[str, ...]


@dataclass(frozen=True)
class ReversedSpan:
    outcome: ClassVar[Check] = Check.REVERSED_SPAN
    citation: Citation
    path: str
    span: Span


@dataclass(frozen=True)
class PastEnd:
    outcome: ClassVar[Check] = Check.PAST_END
    citation: Citation
    path: str
    line_count: int


@dataclass(frozen=True)
class NotCode:
    outcome: ClassVar[Check] = Check.NOT_CODE
    citation: Citation
    path: str
    line: int
    kind: LineKind


@dataclass(frozen=True)
class RepeatedExternal:
    outcome: ClassVar[Check] = Check.REPEATED_EXTERNAL
    citation: Citation
    first: Citation   # the entry's first citation


@dataclass(frozen=True)
class UnusedExternal:
    outcome: ClassVar[Check] = Check.UNUSED_EXTERNAL
    entry: External


CheckResult = (InRange | OutsideRepository | Orphan | MissingFile | AmbiguousName | ReversedSpan | PastEnd | NotCode
               | RepeatedExternal | UnusedExternal)


def check_citation(tree, citation):
    entry = external(citation)
    if entry is not None:
        return OutsideRepository(citation, entry)
    found = resolve(tree, citation.doc, citation.effective)
    if isinstance(found, NotResolved):
        return {Unresolved.NO_PATH: lambda: Orphan(citation), Unresolved.MISSING: lambda: MissingFile(citation),
                Unresolved.AMBIGUOUS: lambda: AmbiguousName(citation, found.candidates)}[found.reason]()
    for s in citation.spans:
        if s.last < s.first:
            return ReversedSpan(citation, found.path, s)
    kinds = tree.line_kinds(found.path)
    if any(s.first < 1 or s.last > len(kinds) for s in citation.spans):
        return PastEnd(citation, found.path, len(kinds))
    for s in citation.spans:
        if kinds[s.first - 1] != LineKind.CODE:
            return NotCode(citation, found.path, s.first, kinds[s.first - 1])
    return InRange(citation, found.path)


def documents(tree):
    return sorted(p for p in tree.files if p.endswith('.md'))


def check(tree):
    results, first = [], {}
    for doc in documents(tree):
        for c in parse(doc, tree.read(doc)):
            r = check_citation(tree, c)
            if r.outcome == Check.EXTERNAL:
                if r.entry in first:
                    r = RepeatedExternal(c, first[r.entry])
                else:
                    first[r.entry] = c
            results.append(r)
    results.extend(UnusedExternal(e) for e in EXTERNAL if e not in first)
    return results


LINE_KIND_NAMES = {LineKind.BLANK: 'a blank line', LineKind.COMMENT: 'a comment', LineKind.ATTRIBUTE: 'an attribute',
                   LineKind.PUNCTUATION: 'punctuation alone', LineKind.CODE: 'code'}
assert set(LINE_KIND_NAMES) == set(LineKind)


def render_check(r):
    rendered = {
        Check.IN_RANGE: lambda: f'{r.citation.where()}: {r.path}',
        Check.EXTERNAL: lambda: f'{r.citation.where()}: outside the repository',
        Check.ORPHAN: lambda: f'{r.citation.where()}: no path before it in its table cell or paragraph',
        Check.MISSING_FILE: lambda: f'{r.citation.where()}: no such file',
        Check.AMBIGUOUS_NAME: lambda: f'{r.citation.where()}: several files have that name: {", ".join(r.candidates)}',
        Check.REVERSED_SPAN: lambda: f'{r.citation.where()}: {r.span.render()} ends before it starts',
        Check.PAST_END: lambda: f'{r.citation.where()}: {r.path} has {r.line_count} lines',
        Check.NOT_CODE: lambda: f'{r.citation.where()}: {r.path}:{r.line} is {LINE_KIND_NAMES[r.kind]}',
        Check.REPEATED_EXTERNAL: lambda: f'{r.citation.where()}: EXTERNAL lists it once, and it is cited at '
                                         f'{r.first.doc}:{r.first.line}',
        Check.UNUSED_EXTERNAL: lambda: f'{r.entry.doc}: EXTERNAL lists `{r.entry.text}`, which it does not cite',
    }
    assert set(rendered) == set(Check)
    return rendered[r.outcome]()


# ---------------------------------------------------------------------------------------------------------------------
# Diffs

# Every diff is git's Myers diff of text, with its indent heuristic, renames found at 50% with no limit, no context
# fused into a hunk, no external or text-converting driver and no line-ending conversion, whatever the user's or CI's
# configuration or attributes say: the outcomes, and the selftest's tallies, depend on it.
DIFF = ('-c', 'core.autocrlf=false', '-c', 'diff.renames=true', '-c', 'diff.noprefix=false',
        '-c', 'diff.mnemonicPrefix=false', 'diff', '--text', '--diff-algorithm=myers', '--indent-heuristic', '-M50%',
        '-l0', '--inter-hunk-context=0', '--no-ext-diff', '--no-textconv', '--no-color', '--no-relative')


def diff(root, *args, ok=(0,)):
    return git(root, *DIFF, *args, ok=ok)


@dataclass(frozen=True)
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    old_lines: tuple[bytes, ...]
    new_lines: tuple[bytes, ...]


def hunks_of(raw):
    """A `git diff -U0` of one file as its hunks, with their removed and added lines."""
    out = []
    marks = list(HUNK.finditer(raw))
    for i, m in enumerate(marks):
        body = raw[m.end():marks[i + 1].start() if i + 1 < len(marks) else len(raw)].split(b'\n')[1:]
        old = tuple(b[1:] for b in body if b.startswith(b'-'))
        new = tuple(b[1:] for b in body if b.startswith(b'+'))
        a, b, c, d = m.groups()
        out.append(Hunk(int(a), 1 if b is None else int(b), int(c), 1 if d is None else int(d), old, new))
    return out


class Move(enum.Enum):
    """Where a span went in its file's diff."""
    KEPT = enum.auto()
    SHIFTED = enum.auto()
    INTERIOR = enum.auto()       # a range whose first and last lines are there unchanged, with lines inside it changed
    MODIFIED = enum.auto()       # a cited line edited, or the span rewritten: placed only for a line edited one for one
    WRITTEN_AGAIN = enum.auto()  # a cited line removed whose text another hunk wrote at its own number
    UNDECIDED = enum.auto()      # a cited line removed or rewritten, the search for a line like it run out
    ELSEWHERE = enum.auto()      # a cited line DELETED with a copy: its text again once in its hunk, or in its file
    DELETED = enum.auto()        # a cited line removed, or rewritten into no line like it, alone or joined


MOVE_ORDER = (Move.KEPT, Move.SHIFTED, Move.INTERIOR, Move.MODIFIED, Move.WRITTEN_AGAIN, Move.UNDECIDED, Move.ELSEWHERE,
              Move.DELETED)
assert set(MOVE_ORDER) == set(Move) and len(MOVE_ORDER) == len(Move)


class RangeEnd(enum.Enum):
    FIRST = enum.auto()
    LAST = enum.auto()


@dataclass(frozen=True)
class SpanMove:
    """
    Where carry took a span: its Move, its place after the diff when known, and for a cited line the diff did not
    leave in place, its copy: the one line its exact text is on now, which carry names and never takes as its place.
    A span MODIFIED with no place, or UNDECIDED, has toward, where --fix puts it should another span of its citation
    move: each line, or range end, no hunk touched where it is now; a range's end its hunk wrote again once, there;
    and each other on the lines most like it, its copy aside, that grown finds from the line or run like_at found in
    the hunk that removed it, the first of them, or for a range's last end the last, else where the lines before it in
    that hunk put it. moved_end is a range's end that no hunk touched and the lines before it moved, when the other has
    no place: toward puts that end exactly.
    """
    move: Move
    span: Span | None
    copy: Span | None = None
    moved_end: RangeEnd | None = None
    toward: Span | None = None


# A line rewritten into another is the same line edited when difflib's ratio of the two is at least this; below it,
# the line was replaced.
SIMILAR = 0.5


def ratio(old, new):
    return difflib.SequenceMatcher(None, old, new, autojunk=False).ratio()


def similar(old, new):
    matcher = difflib.SequenceMatcher(None, old.decode('utf-8', 'replace'), new.decode('utf-8', 'replace'),
                                      autojunk=False)
    return matcher.real_quick_ratio() >= SIMILAR and matcher.quick_ratio() >= SIMILAR and matcher.ratio() >= SIMILAR


def substantive(line):
    return any(ch.isalnum() for ch in line.decode('utf-8', 'replace'))


def collapsed(line):
    return ' '.join(line.decode('utf-8', 'replace').split())


# A formatter writes the pieces of a line it splits where the line was. The runs tried as a split line start within this
# many new lines of the cited line's place in its hunk, scaled to the hunk's new length, so a large rewritten hunk (a
# regenerated file) costs a bounded search; a hunk of up to JOIN_WINDOW + 1 new lines is searched whole. The usage text
# names both numbers. The runs are tried nearest first, and the search stops after about JOIN_BUDGET units of work, a
# unit about what one character pair costs difflib's full ratio: a quick ratio costs five times its two lengths, a full
# ratio their product. A long cited line among many short new lines can run it out (one of 1073 characters in a
# regenerated hunk of 1740 lines took two minutes without it); such a line may or may not be like a run not tried, so
# the search is UNDECIDED, and the citation a warning that says so.
JOIN_WINDOW = 64
JOIN_BUDGET = 1 << 25


class Likeness(enum.Enum):
    """What like_any found for a removed line among its hunk's new lines."""
    LIKE = enum.auto()        # a new line, or a run of them joined, is like it
    UNLIKE = enum.auto()      # every new line and every run in the window was tried, and none is like it
    UNDECIDED = enum.auto()   # the search ran out of its budget before finding a like run or trying every run


def like_any(h, offset, besides=None, budget=JOIN_BUDGET):
    """
    Whether the line at offset among a hunk's removed lines is like one of the hunk's new lines, or like a run of two
    or more of them joined, whitespace collapsed: a line a formatter split. A join shorter than SIMILAR / (2 - SIMILAR)
    times the line, or longer than 2 / SIMILAR - 1 times it, cannot be like it. besides, the offset of a new line,
    leaves that line out. A search that would spend more than budget stops UNDECIDED.
    """
    return like_at(h, offset, besides, budget)[0]


def like_at(h, offset, besides=None, budget=JOIN_BUDGET):
    """
    like_any's answer, and for LIKE, the offsets among the hunk's new lines of the first and last lines found: the like
    line nearest the line's place, scaled to the hunk, twice, or else the nearest like run's.
    """
    old = h.old_lines[offset]
    new_lines = h.new_lines if besides is None else h.new_lines[:besides] + h.new_lines[besides + 1:]
    near = offset * len(new_lines) // len(h.old_lines)

    def at(k):
        return k if besides is None or k < besides else k + 1

    nearest = sorted(range(len(new_lines)), key=lambda k: (abs(k - near), k))
    like = next((k for k in nearest if similar(old, new_lines[k])), None)
    if like is not None:
        return Likeness.LIKE, (at(like), at(like))
    cited, news = collapsed(old), {}
    shortest, longest = len(cited) * SIMILAR / (2 - SIMILAR), len(cited) * (2 / SIMILAR - 1)
    starts = sorted(range(max(0, near - JOIN_WINDOW), min(len(new_lines), near + JOIN_WINDOW + 1)),
                    key=lambda i: (abs(i - near), i))
    spent = 0
    for i in starts:
        joined = news.setdefault(i, collapsed(new_lines[i]))
        for j in range(i + 1, len(new_lines)):
            new = news.setdefault(j, collapsed(new_lines[j]))
            joined = f'{joined} {new}' if joined and new else joined or new
            if len(joined) > longest:
                break
            if len(joined) < shortest:
                continue
            spent += 5 * (len(cited) + len(joined))
            if spent > budget:
                return Likeness.UNDECIDED, None
            matcher = difflib.SequenceMatcher(None, cited, joined, autojunk=False)
            if matcher.quick_ratio() < SIMILAR:
                continue
            spent += len(cited) * len(joined)
            if spent > budget:
                return Likeness.UNDECIDED, None
            if matcher.ratio() >= SIMILAR:
                return Likeness.LIKE, (at(i), at(j))
    return Likeness.UNLIKE, None


def grown(h, offset, found, besides=None, budget=JOIN_BUDGET):
    """
    The run of a hunk's new lines most like the removed line at offset, joined with whitespace collapsed, of those that
    hold found, the offsets of the first and last lines like_at found, and reach at most JOIN_WINDOW lines past them
    either way: a split line's pieces make up the whole statement, though a line was added among them, while a line
    edited in place stays alone. Of runs as like, the one with fewer lines before found, then after, wins. The search
    stops at the best run so far when it would spend more than budget. besides, the offset of a new line, leaves that
    line out. -> the offsets of the run's first and last lines.
    """
    cited, news = collapsed(h.old_lines[offset]), {}
    count = len(h.new_lines) - (besides is not None)

    def at(k):
        return k if besides is None or k < besides else k + 1

    def joined(first, last):
        pieces = (news.setdefault(k, collapsed(h.new_lines[at(k)])) for k in range(first, last + 1))
        return ' '.join(piece for piece in pieces if piece)

    def like(text):
        matcher.set_seq1(text)
        return matcher

    matcher = difflib.SequenceMatcher(None, autojunk=False)
    matcher.set_seq2(cited)
    first, last = (k if besides is None or k < besides else k - 1 for k in found)
    best, run, spent = like(joined(first, last)).ratio(), (first, last), 0
    for a in range(first, max(first - JOIN_WINDOW, 0) - 1, -1):
        for b in range(last, min(last + JOIN_WINDOW, count - 1) + 1):
            text = joined(a, b)
            if 2 * min(len(cited), len(text)) / ((len(cited) + len(text)) or 1) <= best:
                if len(text) < len(cited):
                    continue
                if b == last:
                    return at(run[0]), at(run[1])
                break
            spent += 5 * (len(cited) + len(text))
            if spent > budget:
                return at(run[0]), at(run[1])
            if like(text).quick_ratio() <= best:
                continue
            spent += len(cited) * len(text)
            if spent > budget:
                return at(run[0]), at(run[1])
            if (this := matcher.ratio()) > best:
                best, run = this, (a, b)
    return at(run[0]), at(run[1])


def written_elsewhere(files, line):
    """
    The one line of the new file with a removed cited line's text, when the text is on one line of the file at the
    base and one after: files gives the two files' lines. The same text may be the same code moved, or the same words
    in other code, so the place is named and never taken.
    """
    old, new = files()
    text = old[line - 1]
    if any(ch.isalnum() for ch in text) and old.count(text) == 1 and new.count(text) == 1:
        return new.index(text) + 1
    return None


def touching(hunks, span):
    """How many lines the hunks before a span add, net, and the hunks that remove a line of it or add one inside it."""
    delta, touched = 0, []
    for h in hunks:
        if h.old_count == 0:          # lines added after old line old_start
            if h.old_start < span.first:
                delta += h.new_count
            elif h.old_start < span.last:
                touched.append(h)
            continue
        if h.old_start + h.old_count - 1 < span.first:
            delta += h.new_count - h.old_count
        elif h.old_start <= span.last:
            touched.append(h)
    return delta, touched


def unchanged_at(hunks, line):
    """Where a line is after the diff if it is there unchanged: untouched, or written again, once, by its hunk."""
    delta, touched = touching(hunks, Span(line, line))
    if not touched:
        return line + delta
    h = touched[0]
    cited = h.old_lines[line - h.old_start]
    if substantive(cited) and h.old_lines.count(cited) == 1 and h.new_lines.count(cited) == 1:
        return h.new_start + h.new_lines.index(cited)
    return None


def aligned(hunks, line):
    """Where the lines before a line its hunk removed put it, among the lines the hunk wrote."""
    h = touching(hunks, Span(line, line))[1][0]
    return h.new_start + min(line - h.old_start, max(h.new_count - 1, 0))


def carry(hunks, span, files=None, budget=JOIN_BUDGET):
    """
    A span's place after the diff, as a SpanMove. Lines that only moved are KEPT or SHIFTED, and so is a cited line its
    hunk removed and wrote again, unchanged, once, at its own number. A range whose first and last lines are there
    unchanged, with lines inside it removed, added or edited, is INTERIOR, from one to the other. A cited line's copy
    is the line its exact text is on now when the diff did not leave it in place: the one line of its hunk with it, or,
    given files (a function giving the file's lines at the base and after), the line with it when it is on one line of
    each. The same text may be other code, so a copy is named and never taken as the line's place. A cited line whose
    copy another hunk wrote at its own number is WRITTEN_AGAIN. A cited line its hunk removed, or rewrote into lines
    none of which, alone or joined with the lines after it, is like it, is DELETED, or ELSEWHERE when it has a copy: so
    is a range whose first or last line is. A cited line rewritten one line for one into a line like it is MODIFIED,
    where the lines before it put it; any other rewrite of a cited line is MODIFIED with no place; either names its
    copy. One whose search for a split line ran out of budget before deciding is UNDECIDED, and names its copy. A range
    MODIFIED with no place, or UNDECIDED, one of whose ends no hunk touched and the lines before it moved, names that
    end: an end its hunk wrote again elsewhere is a copy, and moves nothing. Either has toward, where --fix puts it.
    """
    delta, touched = touching(hunks, span)
    if not touched:
        return SpanMove(Move.KEPT if delta == 0 else Move.SHIFTED, Span(span.first + delta, span.last + delta))
    first, last = unchanged_at(hunks, span.first), unchanged_at(hunks, span.last)
    single = span.first == span.last
    if single and first == span.first:
        return SpanMove(Move.KEPT, Span(first, first))
    if not single and first is not None and last is not None and first < last:
        return SpanMove(Move.INTERIOR, Span(first, last))
    inner = first if single else None
    found = inner if inner is not None else (written_elsewhere(files, span.first)
                                             if single and files is not None else None)
    copy = None if found is None else Span(found, found)
    if found == span.first:
        return SpanMove(Move.WRITTEN_AGAIN, None, copy)

    found_like = {}

    def edges():
        seen = Likeness.LIKE
        for line in sorted({span.first, span.last}):
            h = next((h for h in touched if h.old_start <= line < h.old_start + h.old_count), None)
            if h is None:
                continue
            likeness, found = like_at(h, line - h.old_start, None if inner is None else inner - h.new_start, budget)
            if likeness == Likeness.UNLIKE:
                return Likeness.UNLIKE
            if likeness == Likeness.UNDECIDED:
                seen = Likeness.UNDECIDED
            else:
                found_like[line] = h, found
        return seen

    def toward():
        """
        Where --fix puts the span, should another span of its citation move: the first of these in which its first
        line is not after its last. Each end no hunk touched is where it is in all three. A range's end its hunk wrote
        again once is there in the first two; any other end is on the lines most like it that grown finds, the first
        of them, or for a range's last end the last, in the first, and in the others where the lines before it in its
        hunk put it, as it is in all three when no line or run like it was found.
        """
        known = {} if single else {span.first: first, span.last: last}

        def places(line, last_end):
            shifted, touched_line = touching(hunks, Span(line, line))
            if not touched_line:
                return (line + shifted,) * 3
            placed = aligned(hunks, line)
            if known.get(line) is not None:
                return known[line], known[line], placed
            if line not in found_like:
                return (placed,) * 3
            h, found = found_like[line]
            run = grown(h, line - h.old_start, found, None if inner is None else inner - h.new_start, budget)
            return h.new_start + (run[1] if last_end else run[0]), placed, placed

        return next(Span(a, b) for a, b in zip(places(span.first, False), places(span.last, not single)) if a <= b)

    moved_end = None
    if not single and (first is None) != (last is None):
        end, was = (RangeEnd.FIRST, span.first) if last is None else (RangeEnd.LAST, span.last)
        shifted, touched_end = touching(hunks, Span(was, was))
        moved_end = end if shifted and not touched_end else None
    one_for_one = all(h.old_count == h.new_count == 1 for h in touched)
    if (any(h.old_count and not h.new_count for h in touched)
            or (one_for_one and not all(similar(h.old_lines[0], h.new_lines[0]) for h in touched))):
        likeness = Likeness.UNLIKE
    else:
        likeness = edges()
    by_likeness = {
        Likeness.UNLIKE: lambda: SpanMove(Move.DELETED, None) if copy is None else SpanMove(Move.ELSEWHERE, None, copy),
        Likeness.UNDECIDED: lambda: SpanMove(Move.UNDECIDED, None, copy, moved_end, toward()),
        Likeness.LIKE: lambda: (SpanMove(Move.MODIFIED, Span(span.first + delta, span.last + delta), copy)
                                if one_for_one else SpanMove(Move.MODIFIED, None, copy, moved_end, toward())),
    }
    assert set(by_likeness) == set(Likeness)
    return by_likeness[likeness]()


# ---------------------------------------------------------------------------------------------------------------------
# follow

class Follow(enum.Enum):
    EDITED = enum.auto()                     # the diff wrote this citation: checked as written
    EXTERNAL = enum.auto()
    ORPHAN = enum.auto()                     # a bare `:N` with no path in force
    WRONG_AT_BASE = enum.auto()              # it failed `check` at the base: not carried, a warning if it passes now
    UNCHANGED = enum.auto()                  # its file, or its lines, did not move
    SHIFTED = enum.auto()                    # its lines moved, unchanged
    INSIDE_CHANGED = enum.auto()             # a range's ends in place, lines inside it changed
    MOVED_AND_INSIDE_CHANGED = enum.auto()   # a range's ends moved, lines inside it changed: the new range is known
    MODIFIED = enum.auto()                   # a cited line edited in place
    MOVED_AND_MODIFIED = enum.auto()         # a cited line edited, and placed elsewhere
    REWRITTEN = enum.auto()                  # a cited line changed with the lines around it: no place is known
    WRITTEN_AGAIN = enum.auto()              # a cited line removed, its text written again at its own number
    UNDECIDED = enum.auto()                  # a cited line removed or rewritten, unknown whether one like it remains
    PARTLY_MOVED = enum.auto()               # cited lines moved to a known place, and others changed with none
    MOVED_ELSEWHERE = enum.auto()            # a cited line deleted, its text now on one line elsewhere: never fixed
    DELETED = enum.auto()                    # a cited line removed, or replaced by a line unlike it
    FILE_DELETED = enum.auto()
    FILE_MOVED = enum.auto()                 # the diff moved its file, and its path no longer names the new one


class Severity(enum.Enum):
    SILENT = enum.auto()
    WARNING = enum.auto()   # the tool cannot tell whether the citation is still right: reported, and the run passes
    ERROR = enum.auto()     # the tool knows the citation is wrong: reported, and the run fails


FOLLOW_SEVERITY = {
    Follow.EDITED: Severity.SILENT, Follow.EXTERNAL: Severity.SILENT, Follow.ORPHAN: Severity.ERROR,
    Follow.WRONG_AT_BASE: Severity.WARNING, Follow.UNCHANGED: Severity.SILENT, Follow.SHIFTED: Severity.ERROR,
    Follow.INSIDE_CHANGED: Severity.WARNING, Follow.MOVED_AND_INSIDE_CHANGED: Severity.ERROR,
    Follow.MODIFIED: Severity.WARNING, Follow.MOVED_AND_MODIFIED: Severity.ERROR, Follow.REWRITTEN: Severity.WARNING,
    Follow.WRITTEN_AGAIN: Severity.WARNING, Follow.UNDECIDED: Severity.WARNING, Follow.PARTLY_MOVED: Severity.ERROR,
    Follow.MOVED_ELSEWHERE: Severity.ERROR,
    Follow.DELETED: Severity.ERROR, Follow.FILE_DELETED: Severity.ERROR, Follow.FILE_MOVED: Severity.ERROR,
}
assert set(FOLLOW_SEVERITY) == set(Follow)


class Pairing(enum.Enum):
    """
    How a citation now was matched with one at the base. Two document lines are alike when difflib's ratio of their
    words is at least SIMILAR: runs of letters, digits and underscores, outside citations, so table bars and
    punctuation do not count.
    """
    UNTOUCHED = enum.auto()   # on a line the diff did not touch
    SAME_LINE = enum.auto()   # on a line the diff moved, or changed only in its citations' numbers
    REWORDED = enum.auto()    # on a line the diff edited into one like it, the one base citation there meaning the same
    REPLACED = enum.auto()    # likewise, on a new line unlike the one the diff replaced: it may mean a new line


FIXABLE = (Pairing.UNTOUCHED, Pairing.SAME_LINE)


class Status(enum.Enum):
    """A `git diff --name-status` letter, for the letters this tool expects."""
    MODIFIED = 'M'
    TYPE_CHANGED = 'T'
    DELETED = 'D'
    RENAMED = 'R'
    ADDED = 'A'


@dataclass(frozen=True)
class Change:
    status: Status
    new_path: str


@dataclass(frozen=True)
class Carried:
    """The base citation a citation now was carried from, and how the two were paired."""
    base: Citation
    pairing: Pairing


# One type per outcome. Every result holds the citation as written now and its check; one carried from the base also
# holds that citation and how it was paired, and one whose file was followed holds the file at the base.

@dataclass(frozen=True)
class EditedCitation:
    outcome: ClassVar[Follow] = Follow.EDITED
    citation: Citation
    checked: CheckResult


@dataclass(frozen=True)
class OrphanCitation:
    outcome: ClassVar[Follow] = Follow.ORPHAN
    citation: Citation
    checked: CheckResult


@dataclass(frozen=True)
class FromBase:
    citation: Citation
    checked: CheckResult
    carried: Carried


@dataclass(frozen=True)
class ExternalCitation(FromBase):
    outcome: ClassVar[Follow] = Follow.EXTERNAL


@dataclass(frozen=True)
class WrongAtBase(FromBase):
    outcome: ClassVar[Follow] = Follow.WRONG_AT_BASE
    at_base: CheckResult   # its check at the base


@dataclass(frozen=True)
class InFile(FromBase):
    path: str   # the cited file at the base


@dataclass(frozen=True)
class Unchanged(InFile):
    outcome: ClassVar[Follow] = Follow.UNCHANGED


@dataclass(frozen=True)
class Shifted(InFile):
    outcome: ClassVar[Follow] = Follow.SHIFTED
    spans: tuple[Span, ...]
    fixed: bool = False


@dataclass(frozen=True)
class InsideChanged(InFile):
    outcome: ClassVar[Follow] = Follow.INSIDE_CHANGED


@dataclass(frozen=True)
class MovedAndInsideChanged(InFile):
    outcome: ClassVar[Follow] = Follow.MOVED_AND_INSIDE_CHANGED
    spans: tuple[Span, ...]


# copies: each cited line with the outcome's move that has a copy, with its copy: the one line its exact text is on
# now, which may hold the same code moved or other code, and is named and never taken as its place.

@dataclass(frozen=True)
class Modified(InFile):
    outcome: ClassVar[Follow] = Follow.MODIFIED
    copies: tuple[tuple[Span, Span], ...] = ()


@dataclass(frozen=True)
class MovedAndModified(InFile):
    outcome: ClassVar[Follow] = Follow.MOVED_AND_MODIFIED
    spans: tuple[Span, ...]
    copies: tuple[tuple[Span, Span], ...] = ()


@dataclass(frozen=True)
class Rewritten(InFile):
    outcome: ClassVar[Follow] = Follow.REWRITTEN
    copies: tuple[tuple[Span, Span], ...] = ()


@dataclass(frozen=True)
class WrittenAgain(InFile):
    outcome: ClassVar[Follow] = Follow.WRITTEN_AGAIN
    copies: tuple[tuple[Span, Span], ...]   # each at the cited line's own number


@dataclass(frozen=True)
class Undecided(InFile):
    outcome: ClassVar[Follow] = Follow.UNDECIDED
    copies: tuple[tuple[Span, Span], ...] = ()


class Shift(enum.Enum):
    """How a cited span, or a range's end, of a citation PARTLY_MOVED moved."""
    LINES = enum.auto()        # its lines only moved
    CHANGED = enum.auto()      # it moved, its ends there, and lines of it changed
    FIRST_LINE = enum.auto()   # a range with no place whose first line only moved
    LAST_LINE = enum.auto()    # likewise, its last line


@dataclass(frozen=True)
class SpanShift:
    shift: Shift
    cited: Span
    to: Span     # where it is now, or for a range's end, where --fix puts the range


@dataclass(frozen=True)
class PartlyMoved(InFile):
    """
    A citation some of whose spans, or a range's end, moved to a known place, while others changed so that none is
    known: an error, since the tool knows its numbers are wrong, and rest, the warning that stands once what moved is
    re-pointed. --fix re-points it when what moved only moved, and puts a span with no place where carry put it toward,
    a span written again at its own number keeping its numbers; renumbered so by hand, the warning stands too.
    """
    outcome: ClassVar[Follow] = Follow.PARTLY_MOVED
    spans: tuple[Span, ...]             # each cited span where it moved, or carry put it toward; one where two meet
    shifts: tuple[SpanShift, ...]
    unplaced: tuple[Span, ...]          # the cited spans with no place, that rest is about
    rest: Rewritten | WrittenAgain | Undecided
    fixed: bool = False

    @property
    def fixable(self):
        return all(s.shift != Shift.CHANGED for s in self.shifts)


@dataclass(frozen=True)
class MovedElsewhere(InFile):
    outcome: ClassVar[Follow] = Follow.MOVED_ELSEWHERE
    copies: tuple[tuple[Span, Span], ...]   # each cited line deleted, with the one line its text is on now


@dataclass(frozen=True)
class Deleted(InFile):
    outcome: ClassVar[Follow] = Follow.DELETED


@dataclass(frozen=True)
class FileDeleted(InFile):
    outcome: ClassVar[Follow] = Follow.FILE_DELETED


@dataclass(frozen=True)
class FileMoved(InFile):
    outcome: ClassVar[Follow] = Follow.FILE_MOVED
    moved_to: str


FollowResult = (EditedCitation | OrphanCitation | ExternalCitation | WrongAtBase | Unchanged | Shifted
                | InsideChanged | MovedAndInsideChanged | Modified | MovedAndModified | Rewritten | WrittenAgain
                | Undecided | PartlyMoved | MovedElsewhere | Deleted | FileDeleted | FileMoved)
WITH_COPIES = (Modified, MovedAndModified, Rewritten, WrittenAgain, Undecided, MovedElsewhere)


def outcome_severity(r):
    """A result's severity from what the diff did: on a new row, unlike the line it replaced, an error is a warning."""
    s = FOLLOW_SEVERITY[r.outcome]
    if s == Severity.ERROR and isinstance(r, FromBase) and r.carried.pairing == Pairing.REPLACED:
        return Severity.WARNING
    return s


def severity(r):
    return Severity.ERROR if CHECK_FAILS[r.checked.outcome] else outcome_severity(r)


def is_fixed(r):
    return isinstance(r, (Shifted, PartlyMoved)) and r.fixed


def fixable(r):
    """Whether --fix re-points a result: lines that only moved, on a document line the diff did not edit."""
    return ((isinstance(r, Shifted) or isinstance(r, PartlyMoved) and r.fixable)
            and r.carried.pairing in FIXABLE)


def standing(r):
    """What a citation's result leaves to report once --fix ran: nothing of a shift it fixed, rest of a part."""
    if isinstance(r, PartlyMoved) and r.fixed:
        return r.rest
    return None if is_fixed(r) else r


def name_status(raw):
    """`git diff --name-status -z` output: each changed path at the base, with how it changed."""
    parts = paths_of(raw)
    changes, i = {}, 0
    while i < len(parts):
        letter = parts[i][0]
        try:
            status = Status(letter)
        except ValueError as cause:
            raise UnexpectedStatus(parts[i], parts[i + 1]) from cause
        if status == Status.RENAMED:
            changes[parts[i + 1]] = Change(status, parts[i + 2])
            i += 3
        else:
            changes[parts[i + 1]] = Change(status, parts[i + 1])
            i += 2
    return changes


def changes_between(root, base, head):
    """Each path that changed from base to head (a commit id, or None for the working tree)."""
    return name_status(diff(root, '--name-status', '-z', base, *([head] if head else [])))


def file_hunks(root, base, head, old, new):
    return hunks_of(diff(root, '-U0', base, *([head] if head else []), '--', old, new))


def old_line_of(hunks, line):
    """The base line of a line no hunk touched."""
    delta = 0
    for h in hunks:
        if (h.new_start + h.new_count - 1 if h.new_count else h.new_start) >= line:
            break
        delta += h.new_count - h.old_count
    return line - delta


def unnumbered(line):
    """A document line with its citations' numbers taken out."""
    return TOKEN.sub(lambda m: f'`{m.group(1) or ""}:#`', line.decode('utf-8', 'replace').rstrip('\r'))


def same_lines(doc_hunks):
    """
    Each line the diff wrote that is a line it removed, moved or with only its citations' numbers changed, each of the
    two the only line of the diff that reads so: new line -> old line.
    """
    removed, added = {}, {}
    for h in doc_hunks:
        for k, text in enumerate(h.old_lines):
            removed.setdefault(unnumbered(text), []).append(h.old_start + k)
        for k, text in enumerate(h.new_lines):
            added.setdefault(unnumbered(text), []).append(h.new_start + k)
    return {news[0]: removed[text][0] for text, news in added.items()
            if len(news) == 1 and len(removed.get(text, ())) == 1}


WORD = re.compile(r'\w+')


def rewording(base_line, now_line):
    """A document line the diff edited, beside the base line it is paired with: like it when its words are."""
    a, b = (WORD.findall(TOKEN.sub(' ', line)) for line in (base_line, now_line))
    return Pairing.REWORDED if ratio(a, b) >= SIMILAR else Pairing.REPLACED


def pair(base_citations, now_citations, doc_hunks, base_lines, now_lines):
    """
    Each citation now that the diff carried from the base: citation -> Carried; and each the diff renumbered, on a line
    it did not touch, moved or changed only in its citations' numbers, with the base citation it renumbered.
    """
    base_by_line, now_by_line = {}, {}
    for c in base_citations:
        if c.effective is not None:
            base_by_line.setdefault(c.line, []).append(c)
    for c in now_citations:
        if c.effective is not None:
            now_by_line.setdefault(c.line, []).append(c)
    touched_new, touched_old = set(), set()
    for h in doc_hunks:
        touched_new.update(range(h.new_start, h.new_start + h.new_count))
        touched_old.update(range(h.old_start, h.old_start + h.old_count))
    pairs, renumbered, renumbered_from = {}, set(), {}

    def zipped(old, new, pairing):
        for a, b in zip(base_by_line.get(old, []), now_by_line.get(new, [])):
            if a.key == b.key:
                pairs[b] = Carried(a, pairing)
            else:
                renumbered.update((id(a), id(b)))
                renumbered_from[b] = Carried(a, pairing)

    # lines the diff did not touch, and lines it moved or renumbered: the same citations, in the same order, unless a
    # path they continue changed. A citation whose numbers the diff changed is the diff's.
    for line in now_by_line:
        if line not in touched_new:
            zipped(old_line_of(doc_hunks, line), line, Pairing.UNTOUCHED)
    for new, old in same_lines(doc_hunks).items():
        zipped(old, new, Pairing.SAME_LINE)
    # lines it edited: a citation is the base's only when it and one base citation alone, of those left, mean the same
    taken = {id(c.base) for c in pairs.values()} | renumbered
    pool, fresh = {}, {}
    for line in touched_old:
        for a in base_by_line.get(line, []):
            if id(a) not in taken:
                pool.setdefault(a.key, []).append(a)
    for line in touched_new:
        for b in now_by_line.get(line, []):
            if b not in pairs and id(b) not in renumbered:
                fresh.setdefault(b.key, []).append(b)
    for key, now in fresh.items():
        if len(now) == 1 and len(pool.get(key, ())) == 1:
            a, b = pool[key][0], now[0]
            pairs[b] = Carried(a, rewording(base_lines[a.line - 1], now_lines[b.line - 1]))
    return pairs, renumbered_from


def revision(root, rev):
    """A revision's full commit id."""
    try:
        return git(root, 'rev-parse', '--verify', '--quiet', f'{rev}^{{commit}}').decode().strip()
    except GitFailed as failure:
        raise UnknownRevision(rev, failure) from failure


def paired_documents(root, base, base_tree, head, head_tree, changes, wanted):
    """
    Each document at head with citations, or each of those whose path at base is in wanted: (doc, its text, its
    citations, citation -> Carried from base, citation the diff renumbered -> Carried from the base citation).
    """
    renamed_to = {c.new_path: old for old, c in changes.items() if c.status == Status.RENAMED}
    for doc in documents(head_tree):
        base_doc = renamed_to.get(doc, doc)
        if wanted is not None and base_doc not in wanted:
            continue
        text, now = head_tree.citations(doc)
        if not now:
            continue
        if base_doc not in changes:
            pairs, renumbered = {c: Carried(c, Pairing.UNTOUCHED) for c in now if c.effective is not None}, {}
        elif base_doc in base_tree.files and changes[base_doc].status != Status.ADDED:
            base_text, at_base = base_tree.citations(base_doc)
            pairs, renumbered = pair(at_base, now, file_hunks(root, base, head, base_doc, doc),
                                     base_text.split('\n'), text.split('\n'))
        else:
            pairs, renumbered = {}, {}
        yield doc, text, now, pairs, renumbered


def carried(commits, base, head=None, only=None):
    """
    Every citation at head (a commit id, or None for the working tree) followed from base: (doc, its text, its
    results). With only, a set of places at base, just the citations carried from those.
    """
    root = commits.root
    base_tree = commits.tree(base)
    head_tree = commits.worktree() if head is None else commits.tree(head)
    changes = changes_between(root, base, head)
    wanted = None if only is None else {doc for doc, _, _ in only}
    hunks, texts, out = {}, {}, []
    for doc, text, now, pairs, renumbered in paired_documents(root, base, base_tree, head, head_tree, changes,
                                                              wanted):
        results = []
        for c in now:
            if only is not None and not (c in pairs and pairs[c].base.place in only):
                continue
            checked = check_citation(head_tree, c)
            if c.effective is None:
                results.append(OrphanCitation(c, checked))
            elif c in pairs:
                results.append(follow_one(root, base, head, base_tree, head_tree, changes, (hunks, texts), c,
                                          checked, pairs[c]))
            elif c in renumbered:
                # renumbered as --fix re-points a citation PARTLY_MOVED: its warning stands
                r = follow_one(root, base, head, base_tree, head_tree, changes, (hunks, texts), c, checked,
                               renumbered[c])
                results.append(r.rest if isinstance(r, PartlyMoved) and r.spans == c.spans
                               and c.effective == renumbered[c].base.effective else EditedCitation(c, checked))
            else:
                results.append(EditedCitation(c, checked))
        out.append((doc, text, results))
    return out


def follow_one(root, base, head, base_tree, head_tree, changes, found, citation, checked, carried_from):
    """One citation carried from base; found holds each file's hunks, and its lines at both ends, once worked out."""
    hunks, texts = found
    if external(citation) is not None:
        return ExternalCitation(citation, checked, carried_from)
    at_base = check_citation(base_tree, carried_from.base)
    if CHECK_FAILS[at_base.outcome]:
        return WrongAtBase(citation, checked, carried_from, at_base)
    path = at_base.path
    change = changes.get(path)
    if change is None:
        return Unchanged(citation, checked, carried_from, path)
    if change.status == Status.DELETED:
        return FileDeleted(citation, checked, carried_from, path)
    now = resolve(head_tree, citation.doc, citation.effective)
    if isinstance(now, NotResolved) or now.path != change.new_path:
        return FileMoved(citation, checked, carried_from, path, change.new_path)
    if path not in hunks:
        hunks[path] = file_hunks(root, base, head, path, change.new_path)

    def files():
        if path not in texts:
            texts[path] = base_tree.lines(path), head_tree.lines(change.new_path)
        return texts[path]

    return combined((citation, checked, carried_from, path), carried_from.base.spans,
                    [carry(hunks[path], s, files) for s in carried_from.base.spans])


def shift_of(cited, m):
    """How a cited span, or a range's end, moved to a known place, if it did."""
    if m.moved_end is not None:
        return SpanShift(Shift.FIRST_LINE if m.moved_end == RangeEnd.FIRST else Shift.LAST_LINE, cited, m.toward)
    if m.span is None or m.span == cited:
        return None
    return SpanShift(Shift.LINES if m.move == Move.SHIFTED else Shift.CHANGED, cited, m.span)


def settled(m, to):
    """A span's move once it is re-pointed to where it moved: in place there."""
    if m.span is None:
        return SpanMove(m.move, None, m.copy)
    return SpanMove(Move.KEPT if m.move == Move.SHIFTED else m.move, to, m.copy)


def combined(args, cited, moves):
    """
    A citation's outcome from where carry took each of its cited spans: the worst move, named with the copies of the
    spans that have it. A citation some of whose spans moved to a known place while others have none is PARTLY_MOVED,
    an error, unless a span is deleted, which fails as that; --fix writes each span where it moved or carry put it
    toward, once where two land on one place (cited lines joined into one). args are the result's leading fields.
    """
    worst = max((m.move for m in moves), key=MOVE_ORDER.index)
    shifts = tuple(s for c, m in zip(cited, moves) if (s := shift_of(c, m)) is not None)
    if shifts and any(m.span is None for m in moves) and worst not in (Move.ELSEWHERE, Move.DELETED):
        by_cited = {s.cited: s.to for s in shifts}
        to = tuple(by_cited.get(c, c if m.toward is None else m.toward) for c, m in zip(cited, moves))
        return PartlyMoved(*args, tuple(dict.fromkeys(to)), shifts,
                           tuple(c for c, m in zip(cited, moves) if m.span is None),
                           combined(args, to, [settled(m, t) for m, t in zip(moves, to)]))
    spans = tuple(m.span for m in moves)
    copies = tuple((span, m.copy) for span, m in zip(cited, moves) if m.move == worst and m.copy is not None)
    in_place = spans == cited
    by_move = {
        Move.KEPT: lambda: Unchanged(*args),
        Move.SHIFTED: lambda: Shifted(*args, spans),
        Move.INTERIOR: lambda: InsideChanged(*args) if in_place else MovedAndInsideChanged(*args, spans),
        Move.MODIFIED: lambda: (Modified(*args, copies) if in_place else Rewritten(*args, copies) if None in spans
                                else MovedAndModified(*args, spans, copies)),
        Move.WRITTEN_AGAIN: lambda: WrittenAgain(*args, copies),
        Move.UNDECIDED: lambda: Undecided(*args, copies),
        Move.ELSEWHERE: lambda: MovedElsewhere(*args, copies),
        Move.DELETED: lambda: Deleted(*args),
    }
    assert set(by_move) == set(Move)
    return by_move[worst]()


@dataclass(frozen=True)
class FollowRun:
    base: str                          # the base's full commit id
    results: tuple[FollowResult, ...]


def follow(root, base, fix=False):
    base_id = revision(root, base)
    results = []
    with Commits(root) as commits:
        for doc, text, doc_results in carried(commits, base_id):
            results.extend(rewrite(root, doc, text, doc_results, commits.worktree()) if fix else doc_results)
    return FollowRun(base_id, tuple(results))


def rewrite(root, doc, text, results, tree):
    """
    Rewrites the numbers of every citation --fix re-points, keeping the line endings: one SHIFTED, and what moved of
    one PARTLY_MOVED, whose warning then stands for the citation as rewritten, checked again in tree.
    """
    lines = text.split('\n')
    fixed = []
    for r in sorted(results, key=lambda r: (r.citation.line, -r.citation.start)):
        if not fixable(r):
            fixed.append(r)
            continue
        c = r.citation
        line = lines[c.line - 1]
        written = f'{c.path or ""}:{render_spans(r.spans)}'
        lines[c.line - 1] = line[:c.start] + written + line[c.end:]
        if isinstance(r, PartlyMoved):
            now = dataclasses.replace(c, end=c.start + len(written), spans=r.spans)
            fixed.append(dataclasses.replace(r, fixed=True, rest=dataclasses.replace(
                r.rest, citation=now, checked=check_citation(tree, now))))
        else:
            fixed.append(dataclasses.replace(r, fixed=True))
    if any(is_fixed(r) for r in fixed):
        with open(os.path.join(root, doc), 'w', encoding='utf-8', newline='') as f:
            f.write('\n'.join(lines))
    fixed.sort(key=lambda r: (r.citation.line, r.citation.start))
    return fixed


def describe(r):
    """What happened to a citation."""
    rendered = {
        Follow.EDITED: lambda: 'edited',
        Follow.EXTERNAL: lambda: 'outside the repository',
        Follow.ORPHAN: lambda: 'no path before it in its table cell or paragraph',
        Follow.WRONG_AT_BASE: lambda: 'failed its check at the base',
        Follow.UNCHANGED: lambda: 'unchanged',
        Follow.SHIFTED: lambda: f'{r.path} moved it to {render_spans(r.spans)}' + (' (fixed)' if r.fixed else ''),
        Follow.INSIDE_CHANGED: lambda: f'{r.path} changed lines inside the cited range',
        Follow.MOVED_AND_INSIDE_CHANGED: lambda: f'{r.path} moved it to {render_spans(r.spans)} and changed lines '
                                                 'inside it',
        Follow.MODIFIED: lambda: f'{r.path} changed a cited line{also_at(r.copies)}',
        Follow.MOVED_AND_MODIFIED: lambda: (f'{r.path} moved it to {render_spans(r.spans)} and changed a cited line'
                                            f'{also_at(r.copies)}'),
        Follow.REWRITTEN: lambda: f'{r.path} changed a cited line and rewrote the lines around it{also_at(r.copies)}',
        Follow.WRITTEN_AGAIN: lambda: (f'{r.path} removed the cited line and wrote its text again at its own number'
                                       if len(r.copies) == 1 else f'{r.path} removed cited lines and wrote their text '
                                       'again at their own numbers'),
        Follow.UNDECIDED: lambda: (f'{r.path} removed or rewrote a cited line, and could not tell whether a line like '
                                   f'it remains{also_at(r.copies)}'),
        Follow.PARTLY_MOVED: lambda: (f'{r.path} moved {render_shifts(r.shifts)}'
                                      + (f' (fixed: {render_spans(r.spans)})' if r.fixed
                                         else f'; at {render_spans(r.unplaced)}, {describe(r.rest)}')),
        Follow.MOVED_ELSEWHERE: lambda: f'{r.path} deleted or replaced {found_elsewhere(r.copies)}',
        Follow.DELETED: lambda: f'{r.path} deleted or replaced a cited line',
        Follow.FILE_DELETED: lambda: f'{r.path} was deleted',
        Follow.FILE_MOVED: lambda: f'{r.path} moved to {r.moved_to}',
    }
    assert set(rendered) == set(Follow)
    return rendered[r.outcome]()


def render_shifts(shifts):
    """What moved of a citation PARTLY_MOVED, and where to."""
    def one(s):
        rendered = {
            Shift.LINES: lambda: f'{s.cited.render()} to {s.to.render()}',
            Shift.CHANGED: lambda: f'{s.cited.render()} to {s.to.render()} (changed)',
            Shift.FIRST_LINE: lambda: f'the first line of {s.cited.render()} to {s.to.first}',
            Shift.LAST_LINE: lambda: f'the last line of {s.cited.render()} to {s.to.last}',
        }
        assert set(rendered) == set(Shift)
        return rendered[s.shift]()
    return ', '.join(one(s) for s in shifts)


def found_elsewhere(copies):
    """The cited lines a diff deleted whose text is on one line of the file now, and those lines."""
    if len(copies) == 1:
        return f'the cited line, and its text is now on line {copies[0][1].first}'
    return 'cited lines, and their text is now on ' + ', '.join(f'line {new.first} (was {cited.first})'
                                                                  for cited, new in copies)


def also_at(copies):
    """Where the exact text of cited lines a diff rewrote, with a line like them left, is now as well: if any."""
    if not copies:
        return ''
    if len(copies) == 1:
        return f', and its exact text is now also on line {copies[0][1].first}'
    return ', and the exact text of cited lines is now also on ' + ', '.join(f'line {new.first} (was {cited.first})'
                                                                             for cited, new in copies)


def copies_of(r):
    return r.copies if isinstance(r, WITH_COPIES) else ()


def remedy(r, base_id):
    """What to do about a citation follow reports."""
    downgraded = FOLLOW_SEVERITY[r.outcome] == Severity.ERROR and outcome_severity(r) == Severity.WARNING
    if downgraded:
        return 'it is on a new line, unlike the one this change replaced: check which line it means'
    moved_there = 'if it moved there, re-point it; if not, ' if copies_of(r) else ''
    rendered = {
        Follow.EDITED: lambda: 're-point it', Follow.EXTERNAL: lambda: 're-point it',
        Follow.WRONG_AT_BASE: lambda: 'check that it is right now', Follow.UNCHANGED: lambda: 're-point it',
        Follow.ORPHAN: lambda: 'write its path',
        Follow.SHIFTED: lambda: (f'run `tools/docs/citations.py follow {base_id} --fix`, or re-point it'
                                 if r.carried.pairing in FIXABLE else
                                 f're-point it (--fix leaves a line this change edited); if it means what is now '
                                 f'at {render_spans(r.citation.spans)} on purpose, write its path another way, which '
                                 'makes it a new citation'),
        Follow.INSIDE_CHANGED: lambda: 'check that it still holds',
        Follow.MOVED_AND_INSIDE_CHANGED: lambda: 're-point it, and check that it still holds',
        Follow.MODIFIED: lambda: moved_there + 'check that it still holds',
        Follow.MOVED_AND_MODIFIED: lambda: (('if it moved there, re-point it there; if not, ' if r.copies else '')
                                            + 're-point it, and check that it still holds'),
        Follow.REWRITTEN: lambda: moved_there + 'check that it still holds',
        Follow.WRITTEN_AGAIN: lambda: 'check that it still means the same code; if not, re-point it',
        Follow.UNDECIDED: lambda: moved_there + 'check that it still holds',
        Follow.PARTLY_MOVED: lambda: ((f'run `tools/docs/citations.py follow {base_id} --fix` to re-point what moved '
                                       'and keep the warning on the rest, or re-point it by hand and answer for the '
                                       'whole citation' if fixable(r) else
                                       're-point what moved by hand and answer for the whole citation (--fix leaves a '
                                       'line this change edited)' if r.fixable else
                                       're-point what moved by hand, checking what changed, and answer for the whole '
                                       'citation')
                                      + f'; then {remedy(r.rest, base_id)}'),
        Follow.MOVED_ELSEWHERE: lambda: (f'if it means the same code there, re-point it; if it still means the line '
                                         f'at {render_spans(r.citation.spans)}, write its path another way, which '
                                         'makes it a new citation'),
        Follow.DELETED: lambda: (f're-point it; if it still means the line at {render_spans(r.citation.spans)}, write '
                                 'its path another way, which makes it a new citation'),
        Follow.FILE_DELETED: lambda: 're-point it',
        Follow.FILE_MOVED: lambda: 're-point it',
    }
    assert set(rendered) == set(Follow)
    return rendered[r.outcome]()


def now_on(copies):
    """Where the exact text of cited lines is now, for a citation whose check fails: if anywhere."""
    if not copies:
        return ''
    if len(copies) == 1:
        return f'; its exact text is now on line {copies[0][1].first}'
    return '; the exact text of cited lines is now on ' + ', '.join(f'line {new.first} (was {cited.first})'
                                                                     for cited, new in copies)


def render_follow(r, base_id):
    """What happened to a citation and what to do; a failing check speaks for one the diff did not make wrong."""
    if is_fixed(r):
        return f'{r.citation.where()}: {describe(r)}'
    if CHECK_FAILS[r.checked.outcome] and outcome_severity(r) != Severity.ERROR:
        return f'{render_check(r.checked)}{now_on(copies_of(r))}: re-point it'
    return f'{r.citation.where()}: {describe(r)}: {remedy(r, base_id)}'


# ---------------------------------------------------------------------------------------------------------------------
# races

class Site(enum.Enum):
    """The merge a race is at."""
    PULL_REQUEST = enum.auto()   # HEAD, a pull request's merge onto <base>, its first parent
    BRANCH = enum.auto()         # a merge inside the branch


@dataclass(frozen=True)
class NoForkPoint(ToolFailure):
    """A merge with a parent that has no commit in common with the others."""
    merge: str
    parent: str
    cause: GitFailed


@dataclass(frozen=True)
class Race:
    result: FollowResult   # the citation now, followed from the parent whose side wrote it
    merge: str
    site: Site


@dataclass(frozen=True)
class RaceRun:
    base: str
    merges: tuple[str, ...]
    races: tuple[Race, ...]


def written_since(commits, fork, side):
    """Where, at commit side, are the citations its side wrote since fork: added, or with path or numbers changed."""
    changes = changes_between(commits.root, fork, side)
    pairs = paired_documents(commits.root, fork, commits.tree(fork), side, commits.tree(side), changes, set(changes))
    return {c.place for _, _, now, paired, _ in pairs for c in now if c.effective is not None and c not in paired}


def raced(commits, side, head, written):
    """Each citation written on side that the diff from side to head made wrong, or may have: its place at side."""
    return {r.carried.base.place: r for _, _, results in carried(commits, side, head, written) for r in results
            if isinstance(r, InFile) and outcome_severity(r) != Severity.SILENT}


def races(root, base):
    """
    Each citation a side of a merge from base to HEAD wrote, that the merge's other sides made wrong and that is still
    wrong in the working tree. At a pull request's merge, only the pull request's side: `follow` carries the target's.
    """
    base_id = revision(root, base)
    head = revision(root, 'HEAD')
    listed = [line.split() for line in git(root, 'rev-list', '--merges', '--parents', f'{base_id}..{head}').decode()
              .splitlines()]
    merges = tuple(merge for merge, *_ in listed)
    found = {}
    with Commits(root) as commits:
        for merge, *parents in listed:
            site = Site.PULL_REQUEST if merge == head and parents[0] == base_id else Site.BRANCH
            for side in parents[1:] if site == Site.PULL_REQUEST else parents:
                others = [p for p in parents if p != side]
                try:
                    fork = git(root, 'merge-base', side, *others).decode().strip()
                except GitFailed as failure:
                    raise NoForkPoint(merge, side, failure) from failure
                written = written_since(commits, fork, side)
                if not written:
                    continue
                at_merge = raced(commits, side, merge, written)
                if not at_merge:
                    continue
                for place, r in raced(commits, side, None, set(at_merge)).items():
                    found.setdefault(r.citation.place, Race(r, merge, site))
    return RaceRun(base_id, merges, tuple(sorted(found.values(), key=lambda race: race.result.citation.place)))


# What the other side of a race did to the cited code, by the outcome it gave the citation.
RACE_ACTION = {
    Follow.EDITED: 'changed the cited code', Follow.EXTERNAL: 'changed the cited code',
    Follow.ORPHAN: 'changed the cited code', Follow.WRONG_AT_BASE: 'changed the cited code',
    Follow.UNCHANGED: 'changed the cited code', Follow.SHIFTED: 'moved the cited code',
    Follow.INSIDE_CHANGED: 'changed the cited code',
    Follow.MOVED_AND_INSIDE_CHANGED: 'moved and changed the cited code',
    Follow.MODIFIED: 'changed the cited code', Follow.MOVED_AND_MODIFIED: 'moved and changed the cited code',
    Follow.REWRITTEN: 'changed the cited code', Follow.WRITTEN_AGAIN: 'removed and wrote again the cited line',
    Follow.UNDECIDED: 'changed the cited code', Follow.PARTLY_MOVED: 'moved and changed the cited code',
    Follow.MOVED_ELSEWHERE: 'removed the cited line',
    Follow.DELETED: 'removed the cited line', Follow.FILE_DELETED: 'deleted the cited file',
    Follow.FILE_MOVED: 'renamed the cited file',
}
assert set(RACE_ACTION) == set(Follow)


def render_race(race):
    r = race.result
    action = RACE_ACTION[r.outcome]
    error = outcome_severity(r) == Severity.ERROR
    what = {
        Site.PULL_REQUEST: lambda: (f'the target {action} since this branch was based: '
                                    + ('update the branch and re-point it' if error else 'check that it still holds')),
        Site.BRANCH: lambda: (f'the other side of merge {race.merge[:12]} {action}: '
                              + ('re-point it' if error else 'check that it still holds')),
    }
    assert set(what) == set(Site)
    return f'{r.citation.where()}: {describe(r)}; {what[race.site]()}'


# ---------------------------------------------------------------------------------------------------------------------
# Entry

def repository_root(cwd):
    return git(cwd, 'rev-parse', '--show-toplevel').decode().strip()


def run_check(root):
    results = check(WorkTree(root))
    failures = [r for r in results if CHECK_FAILS[r.outcome]]
    for r in failures:
        print(render_check(r))
    cited = [r for r in results if r.outcome != Check.UNUSED_EXTERNAL]
    external_count = sum(r.outcome == Check.EXTERNAL for r in results)
    print(f'{len(cited)} citations in {len({r.citation.doc for r in cited})} documents, {external_count} outside the '
          f'repository, {len(failures)} failing')
    return 1 if failures else 0


REPORT_PREFIX = {Severity.ERROR: ('error', 'error: '), Severity.WARNING: ('warning', 'warning: ')}


class Reported(enum.Enum):
    """How a follow result was reported, for the tally: as its outcome is, or otherwise."""
    AS_ITS_OUTCOME = enum.auto()
    FIXED = enum.auto()
    AS_WARNING = enum.auto()   # an error outcome on a new row, unlike the line it replaced
    AS_ERROR = enum.auto()     # a silent or warning outcome whose check fails now


REPORTED_AS = {Reported.AS_ITS_OUTCOME: '', Reported.FIXED: ' (fixed)', Reported.AS_WARNING: ' (warning)',
               Reported.AS_ERROR: ' (error)'}
assert set(REPORTED_AS) == set(Reported)


def reported(r):
    if is_fixed(r):
        return Reported.FIXED
    s = severity(r)
    if s == FOLLOW_SEVERITY[r.outcome]:
        return Reported.AS_ITS_OUTCOME
    return {Severity.WARNING: Reported.AS_WARNING, Severity.ERROR: Reported.AS_ERROR}[s]


def report_line(s, citation, text, in_actions):
    command, plain = REPORT_PREFIX[s]
    return f'::{command} file={citation.doc},line={citation.line}::{text}' if in_actions else plain + text


def follow_report(run, in_actions):
    """The lines a follow run prints, and whether it fails."""
    lines = [render_follow(r, run.base) for r in run.results if is_fixed(r)]
    left = [s for s in map(standing, run.results) if s is not None]
    failing = [r for r in left if severity(r) == Severity.ERROR]
    for s, rs in ((Severity.ERROR, failing), (Severity.WARNING, [r for r in left if severity(r) == Severity.WARNING])):
        lines.extend(report_line(s, r.citation, render_follow(r, run.base), in_actions) for r in rs)
    tally = {}
    for r in run.results:
        key = r.outcome, reported(r)
        tally[key] = tally.get(key, 0) + 1
    lines.append(', '.join(f'{tally[o, how]} {o.name.lower().replace("_", " ")}{REPORTED_AS[how]}'
                           for o in Follow for how in Reported if (o, how) in tally) or 'no citations')
    return lines, bool(failing)


def race_report(run, in_actions):
    """The lines a races run prints, and whether it fails."""
    lines = [report_line(severity(race.result), race.result.citation, render_race(race), in_actions)
             for s in (Severity.ERROR, Severity.WARNING) for race in run.races if severity(race.result) == s]
    failing = any(severity(race.result) == Severity.ERROR for race in run.races)
    lines.append(f'merge commits after {run.base[:12]}: {len(run.merges)}; citations reported: {len(run.races)}')
    return lines, failing


def in_actions():
    return os.environ.get('GITHUB_ACTIONS') == 'true'


def main(args, cwd='.'):
    if args == ['check']:
        return run_check(repository_root(cwd))
    if len(args) in (2, 3) and args[0] == 'follow' and args[2:] in ([], ['--fix']):
        lines, failed = follow_report(follow(repository_root(cwd), args[1], args[2:] == ['--fix']), in_actions())
    elif len(args) == 2 and args[0] == 'races':
        lines, failed = race_report(races(repository_root(cwd), args[1]), in_actions())
    else:
        raise Usage(tuple(args))
    print('\n'.join(lines))
    return 1 if failed else 0


# ---------------------------------------------------------------------------------------------------------------------
# selftest

# Configuration a contributor or a runner might have, every key of which would change what git prints for this tool,
# were the tool not to pin it. The selftest runs under it, with HOSTILE_ATTRIBUTES as every repository's attributes:
# no file is text to diff unless the diff says so.
HOSTILE_GIT_CONFIG = (
    ('diff.algorithm', 'histogram'), ('diff.indentHeuristic', 'false'), ('diff.interHunkContext', '9'),
    ('diff.context', '7'), ('diff.renames', 'copies'), ('diff.noprefix', 'true'), ('diff.mnemonicPrefix', 'true'),
    ('diff.relative', 'true'), ('diff.external', 'false'), ('color.ui', 'always'), ('color.diff', 'always'),
)
HOSTILE_ATTRIBUTES = '* -diff\n'


class Step(enum.Enum):
    """One change a property test's edit script makes to its file, at a line it chose."""
    INSERT = enum.auto()    # an unrelated line added there
    DELETE = enum.auto()
    EDIT = enum.auto()      # its last word changed: like it
    REPLACE = enum.auto()   # an unrelated line written over it
    ABOVE = enum.auto()     # nudged to a ratio just at or above SIMILAR
    BELOW = enum.auto()     # nudged to a ratio just below SIMILAR
    SHUFFLE = enum.auto()   # moved up to 3 lines away
    MOVE = enum.auto()      # moved anywhere


class LineTruth(enum.Enum):
    """What an edit script did to a line of the property test's file."""
    KEPT = enum.auto()
    MOVED = enum.auto()               # unchanged, at another line
    EDITED_IN_PLACE = enum.auto()     # rewritten into a line like it (ratio at least SIMILAR), at its line
    EDITED_AND_MOVED = enum.auto()
    REPLACED_IN_PLACE = enum.auto()   # rewritten into a line unlike it, at its line
    REPLACED_AND_MOVED = enum.auto()
    REMOVED = enum.auto()


class RangeTruth(enum.Enum):
    """What an edit script did to a range of the property test's file."""
    KEPT = enum.auto()
    MOVED = enum.auto()
    INSIDE_CHANGED = enum.auto()   # both ends there unchanged, lines inside it changed
    END_MOVED = enum.auto()        # both ends there unchanged, one of them removed by the diff and written again
    END_CHANGED = enum.auto()      # an end rewritten
    END_REMOVED = enum.auto()


class DiffShape(enum.Enum):
    """The diff the property test carries a script's lines through."""
    GIT = enum.auto()        # git's: on files this small, the shortest edit, which never writes a line again in the
                             # hunk that removes it
    ONE_HUNK = enum.auto()   # the same change as one hunk, as git may write a large one past its cost cutoff: a line
                             # that moved, inside it, is written again in its own hunk


def one_hunk(old, new):
    """Two files' change as one hunk, from the first line that differs to the last."""
    prefix = next((k for k, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
    suffix = next((k for k, (a, b) in enumerate(zip(reversed(old[prefix:]), reversed(new[prefix:]))) if a != b),
                  min(len(old), len(new)) - prefix)
    if len(old) == len(new) == prefix:
        return []
    olds, news = old[prefix:len(old) - suffix], new[prefix:len(new) - suffix]
    return [Hunk(prefix + 1 if olds else prefix, len(olds), prefix + 1 if news else prefix, len(news),
                 tuple(t.encode() for t in olds), tuple(t.encode() for t in news))]


def carry_property(seed, scripts):
    """
    Random edit scripts over a file of distinct lines, each line, and five ranges, carried through git's diff of them
    and through the same change as one hunk, with the two files' lines, and held to the truth. A line that survived
    unchanged is KEPT or SHIFTED to exactly where it is when the diff left it in place, or wrote it again at its own
    number in the hunk that removed it. Otherwise (it moved past other lines) it has no place and names exactly where
    it is as its copy: WRITTEN_AGAIN when another hunk wrote it at its own number, ELSEWHERE when no line like it is
    left in its hunk, and MODIFIED when one is. A line rewritten has no copy; where the diff wrote what it is now in its
    own hunk, it is MODIFIED and placed only where it is, and there where the diff rewrote it alone, one line for one.
    A line removed, rewritten into a line unlike it, or rewritten in another hunk is judged by the rest of its hunk:
    MODIFIED when a line like it is left there, DELETED when none is. A line MODIFIED with no line like it in its own
    hunk is placed only where the diff rewrote its line one line for one, where it was. A range whose ends survived
    unchanged, in place in the diff, is carried to them exactly, as INTERIOR when anything between them changed; one
    whose end did not has no place, or the exact one. Scripts insert, remove, edit and replace lines, move a line a few
    lines or anywhere, and rewrite lines across SIMILAR both ways: a line edited at its end, a line of other letters,
    and a line with letters replaced until its ratio to the original is just above or just below it.
    """
    import random
    import tempfile
    rng = random.Random(seed)
    words = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india', 'juliet', 'kilo',
             'lima', 'mike', 'november', 'oscar', 'papa', 'quebec', 'romeo', 'sierra', 'tango']
    tally = {}

    def unrelated():
        return ''.join(rng.choice('qwxzjkvbpy') for _ in range(rng.randint(12, 30)))

    def nudged(text, low, high):
        while True:
            chars = list(text)
            for at in rng.sample(range(len(text)), rng.randint(len(text) // 3, 2 * len(text) // 3)):
                chars[at] = rng.choice('QWXZJKVBPY')
            out = ''.join(chars)
            if low <= ratio(text, out) < high:
                return out

    def count(key):
        tally[key] = tally.get(key, 0) + 1

    with tempfile.TemporaryDirectory() as d:
        for script in range(scripts):
            size = 30
            original = {i: f'value_{i} = combine({rng.choice(words)}, {rng.choice(words)});'
                        for i in range(1, size + 1)}
            lines = [(i, original[i]) for i in range(1, size + 1)]
            fresh = iter(range(size + 1, 10 ** 6))
            for _ in range(rng.randint(1, 6)):
                step, at = rng.choice(tuple(Step)), rng.randrange(len(lines) or 1)
                if step == Step.INSERT or not lines:
                    lines.insert(at, (next(fresh), unrelated()))
                elif step == Step.DELETE:
                    del lines[at]
                elif step in (Step.SHUFFLE, Step.MOVE):
                    to = (min(max(0, at + rng.choice((-3, -2, -1, 1, 2, 3))), len(lines) - 1) if step == Step.SHUFFLE
                          else rng.randrange(len(lines)))
                    lines.insert(to, lines.pop(at))
                elif step == Step.EDIT:
                    i, text = lines[at]
                    head, _, _ = text.rpartition(', ')
                    lines[at] = (i, f'{head}, {rng.choice([w for w in words if w not in text])}_{i});')
                elif step == Step.REPLACE or lines[at][0] > size:
                    lines[at] = (lines[at][0], unrelated())
                else:
                    assert step in (Step.ABOVE, Step.BELOW), step
                    i = lines[at][0]
                    lines[at] = (i, nudged(original[i], *((SIMILAR, SIMILAR + 0.1) if step == Step.ABOVE
                                                          else (SIMILAR - 0.1, SIMILAR))))
            with open(os.path.join(d, 'a'), 'w') as f:
                f.write(''.join(original[i] + '\n' for i in range(1, size + 1)))
            with open(os.path.join(d, 'b'), 'w') as f:
                f.write(''.join(text + '\n' for _, text in lines))
            hunks = hunks_of(diff(d, '--no-index', '-U0', 'a', 'b', ok=(0, 1)))
            where = {i: (p, text) for p, (i, text) in enumerate(lines, 1) if i <= size}
            texts = [original[i] for i in range(1, size + 1)], [text for _, text in lines]

            def files():
                return texts

            def state(i):
                if i not in where:
                    return LineTruth.REMOVED
                p, text = where[i]
                if text == original[i]:
                    return LineTruth.KEPT if p == i else LineTruth.MOVED
                if ratio(original[i], text) >= SIMILAR:
                    return LineTruth.EDITED_IN_PLACE if p == i else LineTruth.EDITED_AND_MOVED
                return LineTruth.REPLACED_IN_PLACE if p == i else LineTruth.REPLACED_AND_MOVED

            ranges = [tuple(sorted(rng.sample(range(1, size + 1), 2))) for _ in range(5)]
            for shape, hs in ((DiffShape.GIT, hunks), (DiffShape.ONE_HUNK, one_hunk(*texts))):
                lines_and_ranges(script, shape, hs, where, original, state, files, ranges, count)
    return tally


def lines_and_ranges(script, shape, hunks, where, original, state, files, ranges, count):
    """The property test's lines and ranges of one script, carried through one diff of it, held to the truth."""
    def visible(i):
        """Whether the diff left a line that is still there untouched, or wrote what it is now in its own hunk."""
        touched = touching(hunks, Span(i, i))[1]
        return not touched or any(h.new_start <= where[i][0] < h.new_start + h.new_count for h in touched)

    for i in range(1, len(original) + 1):
        got = carry(hunks, Span(i, i), files)
        move, span, copy = got.move, got.span, got.copy
        truth = state(i)
        case = (script, shape, i, truth, got, where.get(i), hunks)
        delta, touched = touching(hunks, Span(i, i))
        alone = len(touched) == 1 and touched[0].old_count == touched[0].new_count == 1
        p = where[i][0] if i in where else None
        written = p is not None and any(h.new_start <= p < h.new_start + h.new_count for h in touched)
        unchanged = truth in (LineTruth.KEPT, LineTruth.MOVED)
        kept_like = any(like_any(h, i - h.old_start, p - h.new_start if unchanged and written else None)
                        == Likeness.LIKE for h in touched if h.old_start <= i < h.old_start + h.old_count)
        if unchanged and (not touched or written and p == i):
            assert got == SpanMove(Move.KEPT if p == i else Move.SHIFTED, Span(p, p)), case
        elif truth in (LineTruth.EDITED_IN_PLACE, LineTruth.EDITED_AND_MOVED) and written:
            assert move == Move.MODIFIED and span in (None, Span(p, p)) and copy is None, case
            assert not alone or span == Span(p, p), case
        else:
            # the diff removed the line, and wrote what it is now, if anything, elsewhere in its hunk, in another hunk
            # or as a line unlike it: the rest of its hunk judges it, and an unchanged line names where it is
            assert copy == (Span(p, p) if unchanged else None), case
            assert move == (Move.WRITTEN_AGAIN if unchanged and p == i else Move.MODIFIED if kept_like
                            else Move.ELSEWHERE if unchanged else Move.DELETED), case
            assert span == (Span(i + delta, i + delta) if move == Move.MODIFIED and alone else None), case
        near = i in where and where[i][1] != original[i] and abs(ratio(original[i], where[i][1]) - SIMILAR) < 0.1
        assert got.moved_end is None, case
        # one with no place has where --fix puts it: on the line nearest its place in its hunk like it alone, its copy
        # aside, when there is one, as the scripts split no line for it to grow into a run; else among the lines its
        # hunk wrote
        assert (got.toward is not None) == (move in (Move.MODIFIED, Move.UNDECIDED) and span is None), case
        if got.toward is not None:
            h = next(h for h in touched if h.old_start <= i < h.old_start + h.old_count)
            at, besides = got.toward.first - h.new_start, None if copy is None else copy.first - h.new_start
            assert got.toward.last == got.toward.first and 0 <= at < h.new_count, case
            assert at != besides and similar(h.old_lines[i - h.old_start], h.new_lines[at]) or not any(
                similar(h.old_lines[i - h.old_start], new) for k, new in enumerate(h.new_lines) if k != besides), case
        count((shape, truth, move, span is not None, copy is not None, near, False))
    for first, last in ranges:
        got = carry(hunks, Span(first, last), files)
        move, span = got.move, got.span
        ends = (state(first), state(last))
        case = (script, shape, first, last, ends, got, hunks)
        assert got.copy is None, case
        unchanged = all(e in (LineTruth.KEPT, LineTruth.MOVED) for e in ends)
        p, q = (where[first][0], where[last][0]) if unchanged else (None, None)
        if unchanged and not touching(hunks, Span(first, last))[1]:
            truth = RangeTruth.KEPT if p == first else RangeTruth.MOVED
            assert got == SpanMove(Move.KEPT if p == first else Move.SHIFTED, Span(p, q)), case
        elif unchanged and p < q and visible(first) and visible(last):
            truth = RangeTruth.INSIDE_CHANGED
            assert got == SpanMove(Move.INTERIOR, Span(p, q)), case
        else:
            # an end the diff did not leave in place: the span has no place, but where every hunk it touches rewrote
            # one line for one, where the lines before it put it, and there exactly when its ends' text is now
            # in those hunks
            truth = (RangeTruth.END_MOVED if unchanged else RangeTruth.END_REMOVED if LineTruth.REMOVED in ends
                     else RangeTruth.END_CHANGED)
            delta, touched = touching(hunks, Span(first, last))
            one_for_one = all(h.old_count == h.new_count == 1 for h in touched)
            assert move in (Move.DELETED, Move.MODIFIED), case
            assert span == (Span(first + delta, last + delta) if move == Move.MODIFIED and one_for_one else None), case
            if truth == RangeTruth.END_CHANGED and visible(first) and visible(last):
                assert span in (None, Span(where[first][0], where[last][0])), case
        # a range with no place one of whose ends no hunk touched, and the other end not there unchanged, names that end
        # when it moved, exactly where it is, and puts the other among the lines the other's hunk wrote
        known = [(end, e) for end, e in ((RangeEnd.FIRST, first), (RangeEnd.LAST, last))
                 if state(e) in (LineTruth.KEPT, LineTruth.MOVED) and visible(e)]
        moved = (move == Move.MODIFIED and span is None and len(known) == 1
                 and not touching(hunks, Span(known[0][1], known[0][1]))[1] and where[known[0][1]][0] != known[0][1])
        if moved:
            end, e = known[0]
            to = got.toward
            assert got.moved_end == end and (to.first if end == RangeEnd.FIRST else to.last) == where[e][0], case
        else:
            assert got.moved_end is None, case
        # where --fix puts one with no place: an end no hunk touched where it is, the other among the lines its hunk
        # wrote, in order
        assert (got.toward is not None) == (move in (Move.MODIFIED, Move.UNDECIDED) and span is None), case
        if got.toward is not None:
            assert got.toward.first <= got.toward.last, case
            for e, at in ((first, got.toward.first), (last, got.toward.last)):
                shifted, touched_end = touching(hunks, Span(e, e))
                assert (at == e + shifted if not touched_end else
                        touched_end[0].new_start <= at < touched_end[0].new_start + touched_end[0].new_count), case
        count((shape, truth, move, span is not None, False, False, moved))


# The property test's outcomes for seed 266, 150 scripts, under the pinned diff: exact, so a change to carry, to the
# diff it reads or to the model shows here. (diff, truth, move, placed, a copy named, a rewrite within 0.1 of
# SIMILAR, a range with no place naming an end that moved) -> count.
CARRY_TALLY = {
    (DiffShape.GIT, LineTruth.KEPT, Move.KEPT, True, False, False, False): 2562,
    (DiffShape.GIT, LineTruth.KEPT, Move.WRITTEN_AGAIN, False, True, False, False): 8,
    (DiffShape.GIT, LineTruth.MOVED, Move.SHIFTED, True, False, False, False): 1488,
    (DiffShape.GIT, LineTruth.MOVED, Move.MODIFIED, True, True, False, False): 2,
    (DiffShape.GIT, LineTruth.MOVED, Move.MODIFIED, False, True, False, False): 4,
    (DiffShape.GIT, LineTruth.MOVED, Move.ELSEWHERE, False, True, False, False): 98,
    (DiffShape.GIT, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, True, False, False, False): 29,
    (DiffShape.GIT, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, True, False, True, False): 31,
    (DiffShape.GIT, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, False, False, False, False): 10,
    (DiffShape.GIT, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, False, False, True, False): 13,
    (DiffShape.GIT, LineTruth.EDITED_AND_MOVED, Move.MODIFIED, True, False, False, False): 17,
    (DiffShape.GIT, LineTruth.EDITED_AND_MOVED, Move.MODIFIED, True, False, True, False): 14,
    (DiffShape.GIT, LineTruth.EDITED_AND_MOVED, Move.MODIFIED, False, False, False, False): 7,
    (DiffShape.GIT, LineTruth.EDITED_AND_MOVED, Move.MODIFIED, False, False, True, False): 6,
    (DiffShape.GIT, LineTruth.EDITED_AND_MOVED, Move.DELETED, False, False, False, False): 4,
    (DiffShape.GIT, LineTruth.EDITED_AND_MOVED, Move.DELETED, False, False, True, False): 4,
    (DiffShape.GIT, LineTruth.REPLACED_IN_PLACE, Move.MODIFIED, False, False, False, False): 5,
    (DiffShape.GIT, LineTruth.REPLACED_IN_PLACE, Move.MODIFIED, False, False, True, False): 2,
    (DiffShape.GIT, LineTruth.REPLACED_IN_PLACE, Move.DELETED, False, False, False, False): 37,
    (DiffShape.GIT, LineTruth.REPLACED_IN_PLACE, Move.DELETED, False, False, True, False): 40,
    (DiffShape.GIT, LineTruth.REPLACED_AND_MOVED, Move.MODIFIED, False, False, False, False): 3,
    (DiffShape.GIT, LineTruth.REPLACED_AND_MOVED, Move.MODIFIED, False, False, True, False): 3,
    (DiffShape.GIT, LineTruth.REPLACED_AND_MOVED, Move.DELETED, False, False, False, False): 18,
    (DiffShape.GIT, LineTruth.REPLACED_AND_MOVED, Move.DELETED, False, False, True, False): 22,
    (DiffShape.GIT, LineTruth.REMOVED, Move.MODIFIED, True, False, False, False): 2,
    (DiffShape.GIT, LineTruth.REMOVED, Move.MODIFIED, False, False, False, False): 2,
    (DiffShape.GIT, LineTruth.REMOVED, Move.DELETED, False, False, False, False): 69,
    (DiffShape.GIT, RangeTruth.KEPT, Move.KEPT, True, False, False, False): 156,
    (DiffShape.GIT, RangeTruth.MOVED, Move.SHIFTED, True, False, False, False): 69,
    (DiffShape.GIT, RangeTruth.INSIDE_CHANGED, Move.INTERIOR, True, False, False, False): 377,
    (DiffShape.GIT, RangeTruth.END_MOVED, Move.DELETED, False, False, False, False): 31,
    (DiffShape.GIT, RangeTruth.END_CHANGED, Move.MODIFIED, True, False, False, False): 13,
    (DiffShape.GIT, RangeTruth.END_CHANGED, Move.MODIFIED, False, False, False, False): 9,
    (DiffShape.GIT, RangeTruth.END_CHANGED, Move.MODIFIED, False, False, False, True): 5,
    (DiffShape.GIT, RangeTruth.END_CHANGED, Move.DELETED, False, False, False, False): 67,
    (DiffShape.GIT, RangeTruth.END_REMOVED, Move.MODIFIED, False, False, False, True): 2,
    (DiffShape.GIT, RangeTruth.END_REMOVED, Move.DELETED, False, False, False, False): 21,
    (DiffShape.ONE_HUNK, LineTruth.KEPT, Move.KEPT, True, False, False, False): 2570,
    (DiffShape.ONE_HUNK, LineTruth.MOVED, Move.SHIFTED, True, False, False, False): 492,
    (DiffShape.ONE_HUNK, LineTruth.MOVED, Move.MODIFIED, False, True, False, False): 1098,
    (DiffShape.ONE_HUNK, LineTruth.MOVED, Move.ELSEWHERE, False, True, False, False): 2,
    (DiffShape.ONE_HUNK, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, True, False, False, False): 2,
    (DiffShape.ONE_HUNK, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, True, False, True, False): 3,
    (DiffShape.ONE_HUNK, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, False, False, False, False): 37,
    (DiffShape.ONE_HUNK, LineTruth.EDITED_IN_PLACE, Move.MODIFIED, False, False, True, False): 41,
    (DiffShape.ONE_HUNK, LineTruth.EDITED_AND_MOVED, Move.MODIFIED, False, False, False, False): 28,
    (DiffShape.ONE_HUNK, LineTruth.EDITED_AND_MOVED, Move.MODIFIED, False, False, True, False): 24,
    (DiffShape.ONE_HUNK, LineTruth.REPLACED_IN_PLACE, Move.MODIFIED, False, False, False, False): 37,
    (DiffShape.ONE_HUNK, LineTruth.REPLACED_IN_PLACE, Move.MODIFIED, False, False, True, False): 42,
    (DiffShape.ONE_HUNK, LineTruth.REPLACED_IN_PLACE, Move.DELETED, False, False, False, False): 5,
    (DiffShape.ONE_HUNK, LineTruth.REPLACED_AND_MOVED, Move.MODIFIED, False, False, False, False): 21,
    (DiffShape.ONE_HUNK, LineTruth.REPLACED_AND_MOVED, Move.MODIFIED, False, False, True, False): 25,
    (DiffShape.ONE_HUNK, LineTruth.REMOVED, Move.MODIFIED, False, False, False, False): 67,
    (DiffShape.ONE_HUNK, LineTruth.REMOVED, Move.DELETED, False, False, False, False): 6,
    (DiffShape.ONE_HUNK, RangeTruth.KEPT, Move.KEPT, True, False, False, False): 106,
    (DiffShape.ONE_HUNK, RangeTruth.MOVED, Move.SHIFTED, True, False, False, False): 27,
    (DiffShape.ONE_HUNK, RangeTruth.INSIDE_CHANGED, Move.INTERIOR, True, False, False, False): 491,
    (DiffShape.ONE_HUNK, RangeTruth.END_MOVED, Move.MODIFIED, False, False, False, False): 9,
    (DiffShape.ONE_HUNK, RangeTruth.END_CHANGED, Move.MODIFIED, True, False, False, False): 1,
    (DiffShape.ONE_HUNK, RangeTruth.END_CHANGED, Move.MODIFIED, False, False, False, False): 83,
    (DiffShape.ONE_HUNK, RangeTruth.END_CHANGED, Move.MODIFIED, False, False, False, True): 9,
    (DiffShape.ONE_HUNK, RangeTruth.END_CHANGED, Move.DELETED, False, False, False, False): 1,
    (DiffShape.ONE_HUNK, RangeTruth.END_REMOVED, Move.MODIFIED, False, False, False, False): 17,
    (DiffShape.ONE_HUNK, RangeTruth.END_REMOVED, Move.MODIFIED, False, False, False, True): 5,
    (DiffShape.ONE_HUNK, RangeTruth.END_REMOVED, Move.DELETED, False, False, False, False): 1,
}


@contextlib.contextmanager
def git_config(pairs):
    """Git configuration for every git this process runs, as GIT_CONFIG_COUNT gives it, restored after."""
    saved = {k: os.environ.get(k) for k in ['GIT_CONFIG_COUNT'] + [f'GIT_CONFIG_{w}_{n}' for n in range(len(pairs))
                                                                   for w in ('KEY', 'VALUE')]}
    os.environ['GIT_CONFIG_COUNT'] = str(len(pairs))
    for n, (key, value) in enumerate(pairs):
        os.environ[f'GIT_CONFIG_KEY_{n}'], os.environ[f'GIT_CONFIG_VALUE_{n}'] = key, value
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def outside_actions():
    """This process's environment without GitHub Actions' marker, so the script prints as it does outside a run."""
    return {k: v for k, v in os.environ.items() if k != 'GITHUB_ACTIONS'}


def moved_spans(r):
    """Where a result places its citation, for the selftest: the spans of a move, else ()."""
    if isinstance(r, MovedElsewhere):
        return tuple(new for _, new in r.copies)
    return r.spans if isinstance(r, (Shifted, MovedAndInsideChanged, MovedAndModified)) else ()


def pairing_of(r):
    return r.carried.pairing if isinstance(r, FromBase) else None


IDENTITY = ('-c', 'user.name=t', '-c', 'user.email=t@t')


def diffed(before, after):
    """Git's diff of two files' lines, as this tool reads it."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        for name, lines in (('a', before), ('b', after)):
            with open(os.path.join(d, name), 'w', encoding='utf-8') as f:
                f.write(''.join(line + '\n' for line in lines))
        return hunks_of(diff(d, '--no-index', '-U0', 'a', 'b', ok=(0, 1)))


def selftest():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        attributes = os.path.join(d, 'attributes')
        with open(attributes, 'w') as f:
            f.write(HOSTILE_ATTRIBUTES)
        with git_config(HOSTILE_GIT_CONFIG + (('core.attributesFile', attributes),)):
            selftest_parsing()
            selftest_carry()
            selftest_repository()
            selftest_wrong_at_base()
            selftest_follow_cases()
            selftest_races()
    print('selftest ok')


def selftest_parsing():
    # parsing: cells, prose continuations, list items, fences, indented code, headings, shorthand and ranges
    text = '\n'.join([
        '| row | `rs/a/src/x.rs:3`, `:5` | `:7` | `ts/b/src/y.ts:2-4` and `:9` |',
        'Prose `lang/scala/core/m/Z.scala:1` and',
        'on the next line `:2`.',
        '- item `:4`',
        '```',
        '`rs/a/src/x.rs:99`',
        '```',
        '`fp2.rs:238-251, 703` `I[0:32] < n` `xyz.kd5ujc:dilf4s-java:0.1.0` `127.0.0.1:80` `a\\|b.rs:1`',
        '````md',
        '```',
        '`rs/a/src/in-four.rs:1`',
        '````',
        '',
        '    `rs/a/src/indented.rs:1`',
        '',
        'A paragraph `rs/a/src/p.rs:1` that wraps onto a line beginning',
        '#123, which is no heading: `:2`.',
        '- a list',
        '',
        '    `rs/a/src/list.rs:1`, inside the item',
    ])
    got = [(c.line, c.text, c.inherited) for c in parse('d.md', text)]
    assert got == [(1, 'rs/a/src/x.rs:3', None), (1, ':5', 'rs/a/src/x.rs'), (1, ':7', None),
                   (1, 'ts/b/src/y.ts:2-4', None), (1, ':9', 'ts/b/src/y.ts'),
                   (2, 'lang/scala/core/m/Z.scala:1', None), (3, ':2', 'lang/scala/core/m/Z.scala'), (4, ':4', None),
                   (8, 'fp2.rs:238-251, 703', None), (16, 'rs/a/src/p.rs:1', None), (17, ':2', 'rs/a/src/p.rs'),
                   (20, 'rs/a/src/list.rs:1', None)], got
    assert parse('d.md', text)[8].spans == (Span(238, 251), Span(703, 703))
    assert [(c.start, c.end) for c in parse('d.md', 'x `a.rs:12` `:3`')] == [(3, 10), (13, 15)]
    assert [c.text for c in parse('d.md', '# `a.rs:1`\n## h `:2`\n`b.rs:3`\r\n`:4`\r\n')] == ['b.rs:3', ':4']
    assert expand('rs/core/src/cbor.rs') == 'lang/rust/core/src/cbor.rs'
    assert expand('ts/core/src/bytes.ts') == 'lang/ts/packages/core/src/bytes.ts'
    assert expand('crypto/m/keys/Bip39.scala') == 'lang/scala/crypto/src/main/scala/xyz/kd5ujc/crypto/keys/Bip39.scala'
    assert expand('lang/scala/jlvm/t/A.scala') == 'lang/scala/jlvm/src/test/scala/xyz/kd5ujc/jlvm/A.scala'
    assert expand('lang/go/core/codec.go') is None

    # document lines are compared by their words: table bars, punctuation and citations do not count
    assert rewording('| a | b | `x.rs:1` |', '| c | d | `x.rs:1` |') == Pairing.REPLACED
    assert rewording('| seven | the verifier | `a.rs:17` |',
                     '| seven | the verifier, now bounded | `a.rs:17` |') == Pairing.REWORDED
    assert rewording('| six | `a.rs:16` |', '| Added by this change, about something else | `a.rs:16` |') == (
        Pairing.REPLACED)

    # what a cited line is
    K = LineKind
    assert line_kinds('a.rs', ['/// doc', '#[test]', 'fn f() {', '    /* a', '       b */', '}', '', '#![allow(x)]',
                               '    *x = 1;', '//! inner']) == [
        K.COMMENT, K.ATTRIBUTE, K.CODE, K.COMMENT, K.COMMENT, K.PUNCTUATION, K.BLANK, K.ATTRIBUTE, K.CODE, K.COMMENT]
    assert line_kinds('A.scala', ['/**', ' * doc', ' */', '@tailrec', '@deprecated("x", "1")', 'def f = 1',
                                  '@main def run() = ()', '  )']) == [
        K.COMMENT, K.COMMENT, K.COMMENT, K.ATTRIBUTE, K.ATTRIBUTE, K.CODE, K.CODE, K.PUNCTUATION]
    assert line_kinds('a.py', ['# c', '@pytest.mark.parametrize("x", [1])', 'def f():', ']']) == [
        K.COMMENT, K.ATTRIBUTE, K.CODE, K.PUNCTUATION]
    assert line_kinds('a.cddl', ['; c', 'x = uint']) == [K.COMMENT, K.CODE]
    assert line_kinds('a.md', ['# Heading', '', '<!-- c -->', '| --- |', 'text']) == [
        K.CODE, K.BLANK, K.COMMENT, K.CODE, K.CODE]
    assert line_kinds('a.json', ['{', '"a": 1', '}']) == [K.PUNCTUATION, K.CODE, K.PUNCTUATION]
    assert line_kinds('a.go', ['// c', 'func f() {', '}']) == [K.COMMENT, K.CODE, K.PUNCTUATION]



def selftest_carry():
    diff_text = (b'@@ -2,0 +3,2 @@\n+n1\n+n2\n@@ -5 +7 @@\n-old\n+new\n@@ -8,2 +9,0 @@\n-d1\n-d2\n'
                 b'@@ -12 +12,2 @@\n-fn a()\n+x\n+fn a()\n')
    hs = hunks_of(diff_text)
    assert hs[0] == Hunk(2, 0, 3, 2, (), (b'n1', b'n2')), hs
    assert [(h.old_start, h.old_count, h.new_start, h.new_count) for h in hs] == [(2, 0, 3, 2), (5, 1, 7, 1),
                                                                                  (8, 2, 9, 0), (12, 1, 12, 2)]
    M = SpanMove
    cases = [(Span(1, 1), M(Move.KEPT, Span(1, 1))), (Span(2, 2), M(Move.KEPT, Span(2, 2))),
             (Span(3, 3), M(Move.SHIFTED, Span(5, 5))), (Span(5, 5), M(Move.DELETED, None)),
             (Span(6, 6), M(Move.SHIFTED, Span(8, 8))), (Span(8, 8), M(Move.DELETED, None)),
             (Span(10, 11), M(Move.KEPT, Span(10, 11))), (Span(12, 12), M(Move.ELSEWHERE, None, Span(13, 13))),
             (Span(2, 3), M(Move.INTERIOR, Span(2, 5))), (Span(3, 4), M(Move.SHIFTED, Span(5, 6))),
             (Span(13, 13), M(Move.SHIFTED, Span(14, 14))), (Span(4, 5), M(Move.DELETED, None)),
             (Span(5, 8), M(Move.DELETED, None)), (Span(11, 12), M(Move.INTERIOR, Span(11, 13)))]
    for span, expected in cases:
        assert carry(hs, span) == expected, (span, carry(hs, span), expected)
    # a cited line its hunk wrote again once: kept at its own number; elsewhere in the hunk, the copy may be other code
    # (a regenerated file pairs one function's `if err != nil {` with another's), so it is ELSEWHERE when no other new
    # line of the hunk is like the cited line, and MODIFIED naming the copy when one is: edited in place, or its old
    # text written below
    gcd = b'    let g = n.gcd(d);'
    for new, expected in (([gcd, b'x();'], M(Move.KEPT, Span(12, 12))),
                          ([b'x();', gcd], M(Move.ELSEWHERE, None, Span(13, 13))),
                          ([b'    let g = n.gcd(e);', gcd], M(Move.MODIFIED, None, Span(13, 13), toward=Span(12, 12)))):
        hunk = b'@@ -12,2 +12,2 @@\n-' + gcd + b'\n-tail();\n' + b''.join(b'+' + line + b'\n' for line in new)
        assert carry(hunks_of(hunk), Span(12, 12)) == expected, (new, carry(hunks_of(hunk), Span(12, 12)))
    # one line for one: edited in place, edited where the lines before it moved it, or replaced
    assert carry(hunks_of(b'@@ -4 +4 @@\n-let a = 1;\n+let a = 2;\n'), Span(4, 4)) == M(Move.MODIFIED, Span(4, 4))
    assert carry(hunks_of(b'@@ -1,0 +1 @@\n+top\n@@ -4 +5 @@\n-let a = 1;\n+let a = 2;\n'), Span(4, 4)) == M(
        Move.MODIFIED, Span(5, 5))
    assert carry(hunks_of(b'@@ -4 +4 @@\n-let a = 1;\n+zzqx\n'), Span(4, 4)) == M(Move.DELETED, None)
    # a range with a line inside it replaced, removed or added: its ends carry it, moved or not
    assert carry(hunks_of(b'@@ -10 +10 @@\n-let a = 1;\n+zzqx\n'), Span(5, 15)) == M(Move.INTERIOR, Span(5, 15))
    assert carry(hunks_of(b'@@ -1,0 +1 @@\n+top\n@@ -10 +11 @@\n-let a = 1;\n+zzqx\n'), Span(5, 15)) == M(
        Move.INTERIOR, Span(6, 16))
    assert carry(hunks_of(b'@@ -10 +9,0 @@\n-let a = 1;\n@@ -12,0 +12 @@\n+b\n'), Span(5, 15)) == M(
        Move.INTERIOR, Span(5, 15))
    assert carry(hunks_of(b'@@ -4 +4 @@\n-let a = 1;\n+let a = 2;\n'), Span(3, 5)) == M(Move.INTERIOR, Span(3, 5))
    # a range whose first line only moved while its last was split: no place, and its first line's move, with the
    # range --fix puts from there to the last of its last line's pieces
    split_end = hunks_of(b'@@ -0,0 +1,2 @@\n+// a\n+// b\n@@ -12 +14,2 @@\n-    point.x() == sig.r() && n == 32\n'
                         b'+    point.x() == sig.r()\n+        && n == 32\n')
    assert carry(split_end, Span(9, 12)) == M(Move.MODIFIED, None, None, RangeEnd.FIRST, Span(11, 15))
    assert carry(split_end, Span(12, 13)) == M(Move.MODIFIED, None, None, RangeEnd.LAST, Span(14, 16))
    # one whose first line did not move names nothing
    split_only = hunks_of(b'@@ -12 +12,2 @@\n-    point.x() == sig.r() && n == 32\n+    point.x() == sig.r()\n'
                          b'+        && n == 32\n')
    assert carry(split_only, Span(9, 12)) == M(Move.MODIFIED, None, toward=Span(9, 13)), carry(split_only, Span(9, 12))
    # a range whose end is edited, or replaced
    assert carry(hunks_of(b'@@ -5 +5 @@\n-let a = 1;\n+let a = 2;\n'), Span(5, 15)) == M(Move.MODIFIED, Span(5, 15))
    assert carry(hunks_of(b'@@ -15 +15 @@\n-let a = 1;\n+zzqx\n'), Span(5, 15)) == M(Move.DELETED, None)
    # several lines for as many: never placed, never in place, wherever the cited line went; --fix would put it on
    # the line like it, 13, not 12, where the lines before it in its hunk put it
    rewrite5 = hunks_of(b'@@ -10,5 +10,5 @@\n-a1\n-a2\n-fn cited(x)\n-a4\n-a5\n'
                        b'+b1\n+b2\n+b3\n+fn cited(y)\n+b5\n')
    assert aligned(rewrite5, 12) == 12
    assert carry(rewrite5, Span(12, 12)) == M(Move.MODIFIED, None, toward=Span(13, 13)), carry(rewrite5, Span(12, 12))
    same5 = hunks_of(b'@@ -10,5 +10,5 @@\n-a1\n-a2\n-fn cited(x)\n-a4\n-a5\n+b1\n+b2\n+b3\n+fn cited(x)\n+b5\n')
    assert carry(same5, Span(12, 12)) == M(Move.ELSEWHERE, None, Span(13, 13))
    assert carry(same5, Span(11, 12)) == M(Move.MODIFIED, None, toward=Span(11, 13))
    # of two lines like it, --fix would take the one nearest its place, scaled to the hunk: 13, not the first, 10, nor
    # 12, where the lines before it put it; past its copy, the like line after it; and where the lines like a range's
    # ends would reverse it, where the lines before them put them
    nearest = hunks_of(b'@@ -10,3 +10,5 @@\n-let a = alpha(1);\n-let b = bravo(2);\n-let c = charlie(3, 4);\n'
                       b'+let c = charlie(3, 5);\n+xx();\n+yy();\n+let c = charlie(3, 6);\n+zz();\n')
    assert aligned(nearest, 12) == 12 and carry(nearest, Span(12, 12)) == M(Move.MODIFIED, None, toward=Span(13, 13))
    past_copy = hunks_of(b'@@ -12,2 +12,3 @@\n-tail();\n-' + gcd + b'\n+' + gcd + b'\n+x();\n+    let g = n.gcd(e);\n')
    assert carry(past_copy, Span(13, 13)) == M(Move.MODIFIED, None, Span(12, 12), toward=Span(14, 14))
    swapped = hunks_of(b'@@ -10,3 +10,3 @@\n-open_reader(path)?;\n-flush_writer(out);\n-close_all();\n'
                       b'+zz_unrelated();\n+flush_writer(buffer);\n+open_reader(file)?;\n')
    assert carry(swapped, Span(10, 11)) == M(Move.MODIFIED, None, toward=Span(10, 11))
    # a range's end its hunk wrote again once is placed there, as INTERIOR places both: the first line of 9-11 at 12,
    # not on the line like it nearer its place, 10, other code; its last, split, on its last piece, 15
    pad = [f'fn f_{i}() {{ step_{i}(); }}' for i in range(1, 9)]
    tail = [f'fn g_{i}() {{ tail_{i}(); }}' for i in range(7)]
    decoded = ['    let a = decode(input, depth)?;', '    let b = other(x);',
               '    let c = combine(alpha, bravo, charlie);']
    rewritten = ['use top;'] + pad + ['    let a2 = decode(input, limit)?;', '    let z = zz();', decoded[0],
                                      '    let c = combine(', '        alpha, bravo, charlie,', '    );'] + tail
    assert carry(one_hunk(pad + decoded + tail, rewritten), Span(9, 11)) == M(Move.MODIFIED, None, toward=Span(12, 15))
    # and there when the like line of the other end, above it, reverses the range: from 10 to the aligned 11, not 9
    asserted = ['    assert!(ready);', '    let b = other(x);', '    let c = combine(alpha, bravo, charlie);']
    above = ['    let c = combine(alpha, bravo, delta);', asserted[0], 'zz();', 'yy();']
    assert carry(one_hunk(pad + asserted + tail, pad + above + tail), Span(9, 11)) == M(Move.MODIFIED, None,
                                                                                        toward=Span(10, 11))
    # the boundary: a line at exactly SIMILAR to the one it replaced is edited; one just under it, replaced
    assert ratio('abcd', 'abxy') == SIMILAR and ratio('abcde', 'abxyz') < SIMILAR
    assert carry(hunks_of(b'@@ -3 +3 @@\n-abcd\n+abxy\n'), Span(3, 3)) == M(Move.MODIFIED, Span(3, 3))
    assert carry(hunks_of(b'@@ -3 +3 @@\n-abcde\n+abxyz\n'), Span(3, 3)) == M(Move.DELETED, None)
    # a cited line deleted with no line like it left in its hunk is DELETED, whatever the hunk's shape: replaced one for
    # one (D1), replaced by two lines (D2), in a block replaced by one line (D3), removed with its neighbour edited
    # (D4), removed alone (D5), and in a body rewritten shorter (D6)
    fn = ['fn verify(sig: &Sig, key: &Key) -> bool {', '    let digest = hash(sig.message());',
          '    let point = key.mul(sig.scalar());', '    point.x() == sig.r() && digest.len() == 32', '}']
    body = ['fn route(table: &Table) {', '    table.open();', '    table.seal(Kind::Header);',
            '    table.commit_rows();', '    table.flush(Level::All);', '    table.close();', '}']
    deleted = {
        'D1': (fn, fn[:2] + ['    unimplemented!()'] + fn[3:], Span(3, 3)),
        'D2': (fn, fn[:2] + ['    trace!("verify");', '    return false;'] + fn[3:], Span(3, 3)),
        'D3': (fn, fn[:1] + ['    todo!()'] + fn[4:], Span(3, 3)),
        'D4': (fn, fn[:2] + ['    sig.valid()'] + fn[4:], Span(3, 3)),
        'D5': (fn, fn[:2] + fn[3:], Span(3, 3)),
        'D6': (body, body[:1] + ['    let n = 0;', '    assert!(n < 9);', '    unreachable!()'] + body[6:], Span(4, 4)),
    }
    for name, (before, after, span) in deleted.items():
        assert carry(diffed(before, after), span) == M(Move.DELETED, None), (name, carry(diffed(before, after), span))
    # one rewritten with the lines around it into lines like it has no place, and is a warning: a declaration split
    # over lines (Parser.scala:513), and two lines edited together
    scala = ['object P {', '  def canonical(a: Int, b: Int): String =', '    render(a, b)', '}']
    split = scala[:1] + ['  def canonical(', '      a: Int,', '      b: Int): String ='] + scala[2:]
    assert carry(diffed(scala, split), Span(2, 2)) == M(Move.MODIFIED, None, toward=Span(2, 2))
    both = fn[:1] + ['    let digest = hash(sig.body());', '    let point = key.mul(sig.nonce());'] + fn[3:]
    assert carry(diffed(fn, both), Span(3, 3)) == M(Move.MODIFIED, None, toward=Span(3, 3))
    # a cited line a formatter split is like its pieces joined, though each piece is unlike it: arguments one to a line
    # (F1, and with one added, F2), a parameter list (F3), a method chain (F4), a call with an object (F5), a range's
    # first line (F6), and an assignment broken once (S)
    context = [f'value_{i} = combine(alpha, bravo);' for i in range(1, 16)]
    call = '    let digest = verify_signature(&public_key, &message_bytes, &signature, &domain_tag, strict)?;'
    args = ['    let digest = verify_signature(', '        &public_key,', '        &message_bytes,',
            '        &signature,', '        &domain_tag,', '        strict,']
    # Each is MODIFIED with no place, and --fix would put it on the split statement's first line, 10, though F4's and
    # S's nearest piece like it alone is a later one, 13 and 11: the run grows from there to the whole statement. F6,
    # a range whose first line was split, names its last line's move, and --fix puts it from 10 to there. alone:
    # whether a piece alone is like the cited line
    at_10 = M(Move.MODIFIED, None, toward=Span(10, 10))
    parameters = ('  def encodeWithin(value: CanonicalValue, limit: Int, depth: Int, path: Path): Either[TooLarge, '
                  'FlatBytes] =', ['  def encodeWithin(', '      value: CanonicalValue,', '      limit: Int,',
                                   '      depth: Int,', '      path: Path', '  ): Either[TooLarge, FlatBytes] ='])
    split = {
        'F1': (call, args + ['    )?;'], Span(10, 10), True, at_10),
        'F2': (call, args + ['        budget,', '    )?;'], Span(10, 10), True, at_10),
        'F3': (*parameters, Span(10, 10), False, at_10),
        'F4': ('    val out = rows.filter(_.gated).map(row => check(row)).collect { case Left(e) => e }.toList',
               ['    val out = rows', '      .filter(_.gated)', '      .map(row => check(row))',
                '      .collect { case Left(e) => e }', '      .toList'], Span(10, 10), True, at_10),
        'F5': ('  expect(decode(encode(value), { maxDepth: 256, strict: true })).toEqual(value);',
               ['  expect(', '    decode(encode(value), {', '      maxDepth: 256,', '      strict: true,', '    }),',
                '  ).toEqual(value);'], Span(10, 10), False, at_10),
        'F6': (call, args + ['    )?;'], Span(10, 12), True, M(Move.MODIFIED, None, None, RangeEnd.LAST, Span(10, 18))),
        'S': (context[9], ['value_10 =', '  combine(alpha, bravo);'], Span(10, 10), True, at_10),
    }
    for name, (cited, pieces, span, alone, expected) in split.items():
        hunks = diffed(context[:9] + [cited] + context[10:], context[:9] + pieces + context[10:])
        assert any(similar(cited.encode(), piece.encode()) for piece in pieces) == alone, name
        assert carry(hunks, span) == expected, (name, carry(hunks, span))
    # grown takes the whole statement, though a line was added among its pieces and growing one line at a time would
    # stop at it (0.658, then 0.591); past a copy left aside, its offsets count the copy; and out of budget, it keeps
    # what it found, whether the first run it tries costs more than the budget for its quick ratio (395 of 0) or only
    # with its full one (395 + 1530 of 1000)
    combined_8 = b'value_8 = combine(alpha_8, bravo, charlie_8);'
    traced_8 = tuple(p.encode() for p in ('value_8 = combine(', 'trace_step(17);', 'alpha_8,', 'bravo,', 'charlie_8,',
                                          ');'))
    interrupted = Hunk(8, 1, 8, 6, (combined_8,), traced_8)
    behind = Hunk(8, 1, 8, 7, (combined_8,), (combined_8,) + traced_8)
    assert like_at(interrupted, 0) == (Likeness.LIKE, (0, 0)) and like_at(behind, 0, 0) == (Likeness.LIKE, (1, 1))
    assert (grown(interrupted, 0, (0, 0)), grown(behind, 0, (1, 1), 0), grown(interrupted, 0, (0, 0), budget=0),
            grown(interrupted, 0, (0, 0), budget=1000)) == ((0, 5), (1, 6), (0, 0), (0, 0))
    # blank lines around it join as nothing: as like, and left out
    blank_around = Hunk(1, 1, 1, 4, (b'call(alpha, beta);',), (b'', b'call(beta,', b'alpha);', b''))
    assert grown(blank_around, 0, (1, 1)) == (1, 2)
    # in a hunk of more than JOIN_WINDOW + 1 new lines, a split line's pieces are looked for near its place, scaled to
    # the hunk: found there, not at the hunk's start
    cited, pieces = parameters
    filler = [f'{k:04d}'.encode() for k in range(200)]
    olds = (*filler[:50], cited.encode(), *filler[50:100])
    for news, like in ((filler[:100] + [p.encode() for p in pieces] + filler[100:], True),
                       ([p.encode() for p in pieces] + filler, False)):
        assert like_any(Hunk(1, len(olds), 1, len(news), olds, tuple(news)), 50) == (
            Likeness.LIKE if like else Likeness.UNLIKE), like
    # like_at names the run it found nearest the line's place, from its start to the piece that made it like, and grown
    # grows it into the whole declaration
    near_pieces = Hunk(1, len(olds), 1, 206, olds, (*filler[:100], *(p.encode() for p in pieces), *filler[100:]))
    assert like_at(near_pieces, 50) == (Likeness.LIKE, (101, 103)) and grown(near_pieces, 50, (101, 103)) == (100, 105)
    # a search that would spend more than its budget stops UNDECIDED: the same far pieces, on a budget, and the cited
    # line among them, which is UNDECIDED
    far = (*[p.encode() for p in pieces], *filler)
    assert like_any(Hunk(1, len(olds), 1, len(far), olds, far), 50, budget=10 ** 4) == Likeness.UNDECIDED
    assert like_any(Hunk(1, len(olds), 1, len(far), olds, far), 50) == Likeness.UNLIKE
    assert carry([Hunk(1, len(olds), 1, len(far), olds, far)], Span(51, 51), budget=10 ** 4) == M(
        Move.UNDECIDED, None, toward=Span(51, 51))
    # and a range from it to a line past the hunk, which moved, names that line's move
    assert carry([Hunk(1, len(olds), 1, len(far), olds, far)], Span(51, 120), budget=10 ** 4) == M(
        Move.UNDECIDED, None, None, RangeEnd.LAST, Span(51, 225))
    # a cited line deleted whose text is on one line of the file before and after is ELSEWHERE, with that line (M1);
    # one with a line like it left in its hunk is rewritten, and names where its text went (M2); not when the text is
    # on two lines (M3), the line was re-indented (M4), or the span is a range (M5); without the files, it is deleted.
    # One whose text another hunk wrote at its own number is WRITTEN_AGAIN, with that line (M6)
    far = context[:9] + ['new_line_here();'] + context[10:13] + [context[9]] + context[13:]
    near = context[:8] + ['value_9 = combine(alpha, charlie);'] + context[10:13] + [context[9]] + context[13:]
    twice = context[:13] + [context[9]] + context[13:]
    again = context[:6] + ['a();', 'b();', 'c();', context[9]] + context[6:9] + context[10:]
    moved = {
        'M1': (context, far, Span(10, 10), M(Move.ELSEWHERE, None, Span(14, 14))),
        'M2': (context, near, Span(10, 10), M(Move.MODIFIED, None, Span(13, 13), toward=Span(9, 9))),
        'M3': (twice, twice[:9] + ['new_line_here();'] + twice[10:], Span(10, 10), M(Move.DELETED, None)),
        'M4': (context, context[:9] + ['new_line_here();'] + context[10:13] + ['    ' + context[9]] + context[13:],
               Span(10, 10), M(Move.DELETED, None)),
        'M5': (context, far, Span(10, 15), M(Move.DELETED, None)),
        'M6': (context, again, Span(10, 10), M(Move.WRITTEN_AGAIN, None, Span(10, 10))),
    }
    assert far[13] == near[12] == again[9] == context[9]
    assert [(h.old_start, h.old_count, h.new_start, h.new_count) for h in diffed(context, again)] == [(6, 0, 7, 4),
                                                                                                     (10, 1, 13, 0)]
    for name, (before, after, span, expected) in moved.items():
        hunks = diffed(before, after)
        assert carry(hunks, span, lambda: (before, after)) == expected, (name, carry(hunks, span,
                                                                                    lambda: (before, after)))
    assert carry(diffed(context, far), Span(10, 10)) == M(Move.DELETED, None)
    assert carry(diffed(context, near), Span(10, 10)) == M(Move.MODIFIED, None, toward=Span(9, 9))
    assert carry(diffed(context, again), Span(10, 10)) == M(Move.DELETED, None)
    # the budget is spent on full ratios too: a join of the cited line's letters in another order passes the quick
    # ratio, and its full ratio, unlike, would overspend a budget the quick one fits
    letters = b'abcdefghij' * 4
    shuffled = Hunk(1, 1, 1, 2, (letters,), (b'jihgfedcba' * 2, b'jihgfedcba' * 2))
    assert like_any(shuffled, 0) == Likeness.UNLIKE
    assert like_any(shuffled, 0, budget=5 * (40 + 41) + 100) == Likeness.UNDECIDED
    # with no line like it found, --fix would put it where the lines before it put it, among the lines its hunk wrote:
    # the third line of a hunk that wrote two goes on the second
    shrunk = Hunk(1, 3, 1, 2, (b'a1', b'a2', letters), shuffled.new_lines)
    assert carry([shrunk], Span(3, 3), budget=5 * (40 + 41) + 100) == M(Move.UNDECIDED, None, toward=Span(2, 2))
    tally = carry_property(seed=266, scripts=150)
    assert sum(tally.values()) == len(DiffShape) * 150 * (30 + 5), tally
    assert tally == CARRY_TALLY, (git('.', '--version').decode().strip(), sorted(tally.items(), key=str))


def selftest_repository():
    import io
    import tempfile
    with tempfile.TemporaryDirectory() as root:
        def write(path, content, newline=None):
            os.makedirs(os.path.dirname(os.path.join(root, path)) or root, exist_ok=True)
            with open(os.path.join(root, path), 'w', encoding='utf-8', newline=newline) as f:
                f.write(content)

        def commit(message):
            git(root, 'add', '-A')
            git(root, *IDENTITY, 'commit', '-q', '-m', message)

        def quietly(f, *args, **kwargs):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return f(*args, **kwargs), out.getvalue()

        git(root, 'init', '-q', '-b', 'main')
        numbered = ''.join(f'line {i}\n' for i in range(1, 21))
        write('lang/rust/core/src/a.rs', numbered)
        write('lang/rust/core/src/gone.rs', ''.join(f'gone {i}\n' for i in range(1, 21)))
        write('lang/rust/core/src/old.rs', numbered)
        write('lang/rust/core/src/kept.rs', ''.join(f'kept {i}\n' for i in range(1, 21)))
        write('lang/scala/core/src/main/scala/xyz/kd5ujc/core/B.scala', numbered)
        write('lang/java/src/C.java', numbered)
        write('lang/go/core/d.go', numbered)
        write('lang/rust/zk/README.md', 'See `core/src/a.rs:3` and `edwards.rs:252-352`.\n')
        write('docs/p.md', '\n'.join([
            '| row | `rs/core/src/a.rs:5`, `:6` | `lang/scala/core/m/B.scala:7` | `C.java:2` |',
            '| two | `rs/core/src/a.rs:10` | `rs/core/src/gone.rs:3` | `rs/core/src/old.rs:4` |',
            'Prose `rs/core/src/a.rs:12-14` and',
            'then `:18`, edited `rs/core/src/a.rs:19`.',
            '| three | `lang/go/core/d.go:4` | `rs/core/src/a.rs:1, 3` | `kept.rs:2` |',
            '| four | `rs/core/src/later.rs:2` |',
            '| five | `:3` |',
            '| six | `rs/core/src/a.rs:16` |',
            '| seven | the verifier | `rs/core/src/a.rs:17` |',
            '| eight | `lang/go/core/d.go:2-6` |',
            '',
        ]))
        write('docs/crlf.md', 'Windows `rs/core/src/a.rs:8` and `:9`.\r\nNext `rs/core/src/a.rs:1`.\r\n')
        write('docs/renamed.md', 'Renamed `rs/core/src/a.rs:11`.\n')
        commit('base')
        base = git(root, 'rev-parse', 'HEAD').decode().strip()
        tree = WorkTree(root)
        checked = [(r.outcome, getattr(r, 'citation', None) and r.citation.text) for r in check(tree)]
        assert checked == [
            (Check.IN_RANGE, 'rs/core/src/a.rs:8'), (Check.IN_RANGE, ':9'), (Check.IN_RANGE, 'rs/core/src/a.rs:1'),
            (Check.IN_RANGE, 'rs/core/src/a.rs:5'), (Check.IN_RANGE, ':6'),
            (Check.IN_RANGE, 'lang/scala/core/m/B.scala:7'),
            (Check.IN_RANGE, 'C.java:2'), (Check.IN_RANGE, 'rs/core/src/a.rs:10'),
            (Check.IN_RANGE, 'rs/core/src/gone.rs:3'), (Check.IN_RANGE, 'rs/core/src/old.rs:4'),
            (Check.IN_RANGE, 'rs/core/src/a.rs:12-14'), (Check.IN_RANGE, ':18'),
            (Check.IN_RANGE, 'rs/core/src/a.rs:19'), (Check.IN_RANGE, 'lang/go/core/d.go:4'),
            (Check.IN_RANGE, 'rs/core/src/a.rs:1, 3'), (Check.IN_RANGE, 'kept.rs:2'),
            (Check.MISSING_FILE, 'rs/core/src/later.rs:2'), (Check.ORPHAN, ':3'),
            (Check.IN_RANGE, 'rs/core/src/a.rs:16'), (Check.IN_RANGE, 'rs/core/src/a.rs:17'),
            (Check.IN_RANGE, 'lang/go/core/d.go:2-6'), (Check.IN_RANGE, 'rs/core/src/a.rs:11'),
            (Check.IN_RANGE, 'core/src/a.rs:3'), (Check.EXTERNAL, 'edwards.rs:252-352'),
        ] + [(Check.UNUSED_EXTERNAL, None)] * (len(EXTERNAL) - 1), checked
        assert [r.entry for r in check(tree) if r.outcome == Check.UNUSED_EXTERNAL] == list(EXTERNAL[1:])
        assert [r.path for r in check(tree) if r.outcome == Check.IN_RANGE][:3] == ['lang/rust/core/src/a.rs'] * 3

        def one(t, cited, doc='docs/p.md'):
            return check_citation(t, parse(doc, cited)[0])

        assert one(tree, '`rs/core/src/a.rs:21`') == PastEnd(parse('docs/p.md', '`rs/core/src/a.rs:21`')[0],
                                                             'lang/rust/core/src/a.rs', 20)
        assert one(tree, '`rs/core/src/a.rs:0`').outcome == Check.PAST_END
        assert one(tree, '`rs/core/src/a.rs:20`').outcome == Check.IN_RANGE
        assert one(tree, '`rs/core/src/a.rs:4-3`').span == Span(4, 3)
        assert one(tree, '`rs/core/src/nope.rs:1`').outcome == Check.MISSING_FILE
        assert one(tree, '| `:1` |').outcome == Check.ORPHAN
        write('lang/rust/core/src/notes.rs', '/// doc\n#[test]\nfn f() {\n}\n\n')
        write('lang/other/C.java', numbered)
        t2 = WorkTree(root)
        K = LineKind
        assert [(r.outcome, r.line, r.kind) for r in (one(t2, f'`rs/core/src/notes.rs:{n}`') for n in (1, 2, 4))] == [
            (Check.NOT_CODE, 1, K.COMMENT), (Check.NOT_CODE, 2, K.ATTRIBUTE), (Check.NOT_CODE, 4, K.PUNCTUATION)]
        assert one(t2, '`rs/core/src/notes.rs:3-4`').outcome == Check.IN_RANGE
        two_spans = parse('docs/p.md', '`rs/core/src/notes.rs:3, 5`')[0]
        assert one(t2, '`rs/core/src/notes.rs:3, 5`') == NotCode(two_spans, 'lang/rust/core/src/notes.rs', 5, K.BLANK)
        assert one(t2, '`C.java:1`') == AmbiguousName(parse('docs/p.md', '`C.java:1`')[0],
                                                      ('lang/java/src/C.java', 'lang/other/C.java'))
        os.remove(os.path.join(root, 'lang/other/C.java'))
        os.remove(os.path.join(root, 'lang/rust/core/src/notes.rs'))
        # an EXTERNAL entry cited twice
        write('lang/rust/zk/README.md', 'See `core/src/a.rs:3` and `edwards.rs:252-352`, `edwards.rs:252-352`.\n')
        repeated = [r for r in check(WorkTree(root)) if r.outcome == Check.REPEATED_EXTERNAL]
        assert [(r.citation.start, r.first.start) for r in repeated] == [(49, 27)], repeated
        write('lang/rust/zk/README.md', 'See `core/src/a.rs:3` and `edwards.rs:252-352`.\n')
        assert quietly(run_check, root)[0] == 1
        assert quietly(main, ['check'], cwd=root)[0] == 1

        # the diff: two lines added at the top of a.rs, line 6 edited, line 10 deleted, a line added inside 12-14;
        # gone.rs deleted, old.rs renamed, kept.rs moved whole to another directory, B.scala untouched, C.java's
        # line 2 moved by its own hunk, d.go's line 4 edited in place, later.rs added; renamed.md renamed, added.md
        # added; p.md's line 4 renumbered, row six replaced by a new row citing a.rs:16, meaning the new 16, and row
        # seven reworded with its stale a.rs:17 left as it was
        a = numbered.split('\n')
        a = ['new 1', 'new 2'] + a[:5] + ['line 6 changed'] + a[6:9] + a[10:12] + ['inside'] + a[12:]
        write('lang/rust/core/src/a.rs', '\n'.join(a))
        os.remove(os.path.join(root, 'lang/rust/core/src/gone.rs'))
        os.rename(os.path.join(root, 'lang/rust/core/src/old.rs'), os.path.join(root, 'lang/rust/core/src/new.rs'))
        os.makedirs(os.path.join(root, 'lang/rust/other/src'))
        os.rename(os.path.join(root, 'lang/rust/core/src/kept.rs'), os.path.join(root, 'lang/rust/other/src/kept.rs'))
        write('lang/java/src/C.java', 'top\n' + numbered)
        write('lang/go/core/d.go', numbered.replace('line 4\n', 'line 4 changed\n'))
        write('lang/rust/core/src/later.rs', ''.join(f'later {i}\n' for i in range(1, 21)))
        os.rename(os.path.join(root, 'docs/renamed.md'), os.path.join(root, 'docs/moved.md'))
        write('docs/added.md', 'New `rs/core/src/a.rs:3` and `rs/core/src/nope.rs:1`.\n')
        head_p = [
            '| row | `rs/core/src/a.rs:5`, `:6` | `lang/scala/core/m/B.scala:7` | `C.java:2` |',
            '| two | `rs/core/src/a.rs:10` | `rs/core/src/gone.rs:3` | `rs/core/src/old.rs:4` |',
            'Prose `rs/core/src/a.rs:12-14` and',
            'then `:18`, edited `rs/core/src/a.rs:20`.',
            '| three | `lang/go/core/d.go:4` | `rs/core/src/a.rs:1, 3` | `kept.rs:2` |',
            '| four | `rs/core/src/later.rs:2` |',
            '| five | `:3` |',
            '| Added by this change, about something else | `rs/core/src/a.rs:16` |',
            '| seven | the verifier, now bounded | `rs/core/src/a.rs:17` |',
            '| eight | `lang/go/core/d.go:2-6` |',
            '',
        ]
        write('docs/p.md', '\n'.join(head_p))
        commit('head')
        assert changes_between(root, base, None)['lang/rust/core/src/kept.rs'] == Change(
            Status.RENAMED, 'lang/rust/other/src/kept.rs')
        run = follow(root, base)
        got = [(r.citation.doc, r.citation.text, r.outcome, pairing_of(r), moved_spans(r)) for r in run.results]
        U, S, W, X = Pairing.UNTOUCHED, Pairing.SAME_LINE, Pairing.REWORDED, Pairing.REPLACED
        assert got == [
            ('docs/added.md', 'rs/core/src/a.rs:3', Follow.EDITED, None, ()),
            ('docs/added.md', 'rs/core/src/nope.rs:1', Follow.EDITED, None, ()),
            ('docs/crlf.md', 'rs/core/src/a.rs:8', Follow.SHIFTED, U, (Span(10, 10),)),
            ('docs/crlf.md', ':9', Follow.SHIFTED, U, (Span(11, 11),)),
            ('docs/crlf.md', 'rs/core/src/a.rs:1', Follow.SHIFTED, U, (Span(3, 3),)),
            ('docs/moved.md', 'rs/core/src/a.rs:11', Follow.SHIFTED, U, (Span(12, 12),)),
            ('docs/p.md', 'rs/core/src/a.rs:5', Follow.SHIFTED, U, (Span(7, 7),)),
            ('docs/p.md', ':6', Follow.MOVED_AND_MODIFIED, U, (Span(8, 8),)),
            ('docs/p.md', 'lang/scala/core/m/B.scala:7', Follow.UNCHANGED, U, ()),
            ('docs/p.md', 'C.java:2', Follow.SHIFTED, U, (Span(3, 3),)),
            ('docs/p.md', 'rs/core/src/a.rs:10', Follow.DELETED, U, ()),
            ('docs/p.md', 'rs/core/src/gone.rs:3', Follow.FILE_DELETED, U, ()),
            ('docs/p.md', 'rs/core/src/old.rs:4', Follow.FILE_MOVED, U, ()),
            ('docs/p.md', 'rs/core/src/a.rs:12-14', Follow.MOVED_AND_INSIDE_CHANGED, U, (Span(13, 16),)),
            ('docs/p.md', ':18', Follow.SHIFTED, S, (Span(20, 20),)),
            ('docs/p.md', 'rs/core/src/a.rs:20', Follow.EDITED, None, ()),
            ('docs/p.md', 'lang/go/core/d.go:4', Follow.MODIFIED, U, ()),
            ('docs/p.md', 'rs/core/src/a.rs:1, 3', Follow.SHIFTED, U, (Span(3, 3), Span(5, 5))),
            ('docs/p.md', 'kept.rs:2', Follow.UNCHANGED, U, ()),
            ('docs/p.md', 'rs/core/src/later.rs:2', Follow.WRONG_AT_BASE, U, ()),
            ('docs/p.md', ':3', Follow.ORPHAN, None, ()),
            ('docs/p.md', 'rs/core/src/a.rs:16', Follow.SHIFTED, X, (Span(18, 18),)),
            ('docs/p.md', 'rs/core/src/a.rs:17', Follow.SHIFTED, W, (Span(19, 19),)),
            ('docs/p.md', 'lang/go/core/d.go:2-6', Follow.INSIDE_CHANGED, U, ()),
            ('lang/rust/zk/README.md', 'core/src/a.rs:3', Follow.SHIFTED, U, (Span(5, 5),)),
            ('lang/rust/zk/README.md', 'edwards.rs:252-352', Follow.EXTERNAL, U, ()),
        ], got
        fix = f'run `tools/docs/citations.py follow {base} --fix`, or re-point it'
        lines, failed = follow_report(run, in_actions=False)
        assert failed and lines == [
            'error: docs/added.md:1: `rs/core/src/nope.rs:1`: no such file: re-point it',
            f'error: docs/crlf.md:1: `rs/core/src/a.rs:8`: lang/rust/core/src/a.rs moved it to 10: {fix}',
            f'error: docs/crlf.md:1: `:9`: lang/rust/core/src/a.rs moved it to 11: {fix}',
            f'error: docs/crlf.md:2: `rs/core/src/a.rs:1`: lang/rust/core/src/a.rs moved it to 3: {fix}',
            f'error: docs/moved.md:1: `rs/core/src/a.rs:11`: lang/rust/core/src/a.rs moved it to 12: {fix}',
            f'error: docs/p.md:1: `rs/core/src/a.rs:5`: lang/rust/core/src/a.rs moved it to 7: {fix}',
            'error: docs/p.md:1: `:6`: lang/rust/core/src/a.rs moved it to 8 and changed a cited line: re-point it, '
            'and check that it still holds',
            f'error: docs/p.md:1: `C.java:2`: lang/java/src/C.java moved it to 3: {fix}',
            'error: docs/p.md:2: `rs/core/src/a.rs:10`: lang/rust/core/src/a.rs deleted or replaced a cited line: '
            're-point it; if it still means the line at 10, write its path another way, which makes it a new citation',
            'error: docs/p.md:2: `rs/core/src/gone.rs:3`: lang/rust/core/src/gone.rs was deleted: re-point it',
            'error: docs/p.md:2: `rs/core/src/old.rs:4`: lang/rust/core/src/old.rs moved to lang/rust/core/src/new.rs: '
            're-point it',
            'error: docs/p.md:3: `rs/core/src/a.rs:12-14`: lang/rust/core/src/a.rs moved it to 13-16 and changed lines '
            'inside it: re-point it, and check that it still holds',
            f'error: docs/p.md:4: `:18`: lang/rust/core/src/a.rs moved it to 20: {fix}',
            f'error: docs/p.md:5: `rs/core/src/a.rs:1, 3`: lang/rust/core/src/a.rs moved it to 3, 5: {fix}',
            'error: docs/p.md:7: `:3`: no path before it in its table cell or paragraph: write its path',
            'error: docs/p.md:9: `rs/core/src/a.rs:17`: lang/rust/core/src/a.rs moved it to 19: re-point it (--fix '
            'leaves a line this change edited); if it means what is now at 17 on purpose, write its path another way, '
            'which makes it a new citation',
            f'error: lang/rust/zk/README.md:1: `core/src/a.rs:3`: lang/rust/core/src/a.rs moved it to 5: {fix}',
            'warning: docs/p.md:5: `lang/go/core/d.go:4`: lang/go/core/d.go changed a cited line: check that it still '
            'holds',
            'warning: docs/p.md:6: `rs/core/src/later.rs:2`: failed its check at the base: check that it is right now',
            'warning: docs/p.md:8: `rs/core/src/a.rs:16`: lang/rust/core/src/a.rs moved it to 18: it is on a new line, '
            'unlike the one this change replaced: check which line it means',
            'warning: docs/p.md:10: `lang/go/core/d.go:2-6`: lang/go/core/d.go changed lines inside the cited range: '
            'check that it still holds',
            '2 edited, 1 edited (error), 1 external, 1 orphan, 1 wrong at base, 2 unchanged, 10 shifted, '
            '1 shifted (warning), 1 inside changed, 1 moved and inside changed, 1 modified, 1 moved and modified, '
            '1 deleted, 1 file deleted, 1 file moved',
        ], lines
        lines, _ = follow_report(follow(root, base), in_actions=True)
        assert lines[1] == ('::error file=docs/crlf.md,line=1::docs/crlf.md:1: `rs/core/src/a.rs:8`: '
                            f'lang/rust/core/src/a.rs moved it to 10: {fix}'), lines[1]
        assert lines[-2].startswith('::warning file=docs/p.md,line=10::'), lines[-2]
        assert quietly(main, ['follow', base], cwd=root)[0] == 1

        fixed = follow(root, base, fix=True)
        assert [r.citation.text for r in fixed.results if is_fixed(r)] == [
            'rs/core/src/a.rs:8', ':9', 'rs/core/src/a.rs:1', 'rs/core/src/a.rs:11', 'rs/core/src/a.rs:5', 'C.java:2',
            ':18', 'rs/core/src/a.rs:1, 3', 'core/src/a.rs:3'], fixed
        assert WorkTree(root).bytes('docs/crlf.md') == (
            b'Windows `rs/core/src/a.rs:10` and `:11`.\r\nNext `rs/core/src/a.rs:3`.\r\n')
        assert WorkTree(root).read('docs/p.md') == '\n'.join([
            '| row | `rs/core/src/a.rs:7`, `:6` | `lang/scala/core/m/B.scala:7` | `C.java:3` |',
            '| two | `rs/core/src/a.rs:10` | `rs/core/src/gone.rs:3` | `rs/core/src/old.rs:4` |',
            'Prose `rs/core/src/a.rs:12-14` and',
            'then `:20`, edited `rs/core/src/a.rs:20`.',
            '| three | `lang/go/core/d.go:4` | `rs/core/src/a.rs:3, 5` | `kept.rs:2` |',
        ] + head_p[5:])
        assert WorkTree(root).read('lang/rust/zk/README.md') == 'See `core/src/a.rs:5` and `edwards.rs:252-352`.\n'
        # once fixed, the rewritten citations are edits: a second run reports only what needs a person
        again = [(r.citation.text, r.outcome, severity(r)) for r in follow(root, base).results
                 if severity(r) != Severity.SILENT]
        assert again == [('rs/core/src/nope.rs:1', Follow.EDITED, Severity.ERROR),
                         (':6', Follow.MOVED_AND_MODIFIED, Severity.ERROR),
                         ('rs/core/src/a.rs:10', Follow.DELETED, Severity.ERROR),
                         ('rs/core/src/gone.rs:3', Follow.FILE_DELETED, Severity.ERROR),
                         ('rs/core/src/old.rs:4', Follow.FILE_MOVED, Severity.ERROR),
                         ('rs/core/src/a.rs:12-14', Follow.MOVED_AND_INSIDE_CHANGED, Severity.ERROR),
                         ('lang/go/core/d.go:4', Follow.MODIFIED, Severity.WARNING),
                         ('rs/core/src/later.rs:2', Follow.WRONG_AT_BASE, Severity.WARNING),
                         (':3', Follow.ORPHAN, Severity.ERROR),
                         ('rs/core/src/a.rs:16', Follow.SHIFTED, Severity.WARNING),
                         ('rs/core/src/a.rs:17', Follow.SHIFTED, Severity.ERROR),
                         ('lang/go/core/d.go:2-6', Follow.INSIDE_CHANGED, Severity.WARNING)], again
        # a row moved whole elsewhere in the document is carried and fixed; one edited while it moved is reported
        write('docs/p.md', '\n'.join([
            '# Moved', '',
            '| two | `rs/core/src/a.rs:10` | `rs/core/src/gone.rs:3` | `rs/core/src/old.rs:4` |', '',
            '| row | `rs/core/src/a.rs:5`, `:6` | `lang/scala/core/m/B.scala:7` | `C.java:2` |',
            '| three, edited | `lang/go/core/d.go:4` | `rs/core/src/a.rs:1, 3` | `kept.rs:2` |', '']))
        got = [(r.citation.text, r.outcome, pairing_of(r)) for r in follow(root, base).results
               if r.citation.doc == 'docs/p.md']
        assert got == [('rs/core/src/a.rs:10', Follow.DELETED, U), ('rs/core/src/gone.rs:3', Follow.FILE_DELETED, U),
                       ('rs/core/src/old.rs:4', Follow.FILE_MOVED, U), ('rs/core/src/a.rs:5', Follow.SHIFTED, S),
                       (':6', Follow.MOVED_AND_MODIFIED, S), ('lang/scala/core/m/B.scala:7', Follow.UNCHANGED, S),
                       ('C.java:2', Follow.SHIFTED, S), ('lang/go/core/d.go:4', Follow.MODIFIED, W),
                       ('rs/core/src/a.rs:1, 3', Follow.SHIFTED, W), ('kept.rs:2', Follow.UNCHANGED, W)], got
        # two base citations that mean the same, on lines the diff edited: neither is paired
        write('docs/p.md', '\n'.join(['| a | `C.java:5` |', '| b | `C.java:5` |', '']))
        commit('twice')
        write('lang/java/src/C.java', 'one\ntwo\n' + 'top\n' + numbered)
        write('docs/p.md', '\n'.join(['| a, edited | `C.java:5` |', '| b, edited | `C.java:5` |', '']))
        got = [(r.citation.text, r.outcome, pairing_of(r)) for r in follow(root, 'HEAD').results
               if r.citation.doc == 'docs/p.md']
        assert got == [('C.java:5', Follow.EDITED, None), ('C.java:5', Follow.EDITED, None)], got
        # the cited line rewritten with the lines around it, three for two: no place is known, so a warning
        write('docs/p.md', '\n'.join(['| a | `C.java:5` |', '| b | `C.java:5` |', '']))
        write('lang/java/src/C.java', 'top\nline 1\nline 2\nline three\nline four, rewritten\n'
              + ''.join(f'line {i}\n' for i in range(6, 21)))
        run = follow(root, 'HEAD')
        got = [(r.citation.text, r.outcome, severity(r)) for r in run.results if r.citation.doc == 'docs/p.md']
        assert got == [('C.java:5', Follow.REWRITTEN, Severity.WARNING)] * 2, got
        # on a new row, a warning keeps its own remedy: only an error made a warning by the new row names the row
        rewritten = next(r for r in run.results if r.outcome == Follow.REWRITTEN)
        replaced = dataclasses.replace(rewritten, carried=Carried(rewritten.carried.base, Pairing.REPLACED))
        assert remedy(replaced, 'base') == 'check that it still holds'
        assert [ln for ln in follow_report(run, in_actions=False)[0] if 'docs/p.md:1:' in ln] == [
            'warning: docs/p.md:1: `C.java:5`: lang/java/src/C.java changed a cited line and rewrote the lines around '
            'it: check that it still holds']
        try:
            follow(root, 'no-such-revision')
        except UnknownRevision as failure:
            assert failure.revision == 'no-such-revision' and failure.cause.status == 1, failure
        else:
            raise AssertionError('expected an unknown revision')
        try:
            name_status(b'M\0a.rs\0U\0b.rs\0')
        except UnexpectedStatus as failure:
            assert (failure.letter, failure.path) == ('U', 'b.rs'), failure
        else:
            raise AssertionError('expected an unexpected status')
        assert name_status(b'R100\0a.rs\0b.rs\0A\0c.rs\0') == {'a.rs': Change(Status.RENAMED, 'b.rs'),
                                                              'c.rs': Change(Status.ADDED, 'c.rs')}
        with Commits(root) as commits:
            try:
                commits.read('0' * 40, 'HEAD', 'lost.rs')
            except MissingBlob as failure:
                assert (failure.revision, failure.path, failure.reply) == ('HEAD', 'lost.rs', b'0' * 40 + b' missing\n')
            else:
                raise AssertionError('expected a missing blob')
            assert commits.tree(revision(root, 'HEAD')).read('docs/p.md') == WorkTree(root).read('docs/p.md')
        try:
            paths_of(b'ok.rs\0bad-\xff.rs\0')
        except NonUtf8Path as failure:
            assert failure.raw == b'bad-\xff.rs' and isinstance(failure.cause, UnicodeDecodeError), failure
        else:
            raise AssertionError('expected a non-UTF-8 path')
        for args in (['nope'], ['follow', 'HEAD', '--fix', '--fix'], ['follow', 'HEAD', '--other'],
                     ['follow', 'HEAD', '--merged'], ['races'], ['races', 'HEAD', '--fix'], ['pushed', 'HEAD']):
            try:
                main(args, cwd=root)
            except Usage as failure:
                assert failure.args == tuple(args), failure
            else:
                raise AssertionError(('expected a usage refusal', args))
        # the script's exit codes: 0 clean, 1 failing, refusal and usage
        git(root, 'checkout', '-q', '--', '.')
        git(root, 'clean', '-qfd')
        for doc in ('docs/added.md', 'docs/crlf.md', 'docs/moved.md'):
            os.remove(os.path.join(root, doc))
        write('docs/p.md', '| ok | `C.java:3` |\n')
        write('lang/rust/zk/README.md', ''.join(f'`{e.text}`\n' for e in EXTERNAL))
        commit('clean')

        def script(*args):
            run = subprocess.run([sys.executable, os.path.abspath(__file__), *args], cwd=root, capture_output=True,
                                 text=True, env=outside_actions())
            return run.returncode, run.stdout, run.stderr

        assert script('check')[:2] == (0, '9 citations in 2 documents, 8 outside the repository, 0 failing\n'), \
            script('check')
        assert script('follow', 'HEAD')[0] == 0
        assert script('follow', 'HEAD', '--fix')[0] == 0
        raced_run, before = script('races', 'HEAD~1'), revision(root, 'HEAD~1')[:12]
        assert raced_run[:2] == (0, f'merge commits after {before}: 0; citations reported: 0\n'), raced_run
        write('docs/p.md', '| broken | `C.java:99` |\n')
        assert script('check')[0] == 1
        assert script('follow', 'no-such-revision')[0] == 1 and 'refused: UnknownRevision' in script(
            'follow', 'no-such-revision')[2]
        assert script('nope')[0] == 1 and script('nope')[2].startswith('citations.py check')


def selftest_wrong_at_base():
    """
    A base citation that failed its check at the base is checked as written, not carried, and warned of: its numbers
    kept on a row whose other numbers changed may be a fix (parity.md's Cbor.scala:76). And a citation whose numbers
    are kept on purpose, on a reworded row, fails until its path is written another way.
    """
    import tempfile
    with tempfile.TemporaryDirectory() as root:
        def write(path, content):
            os.makedirs(os.path.dirname(os.path.join(root, path)) or root, exist_ok=True)
            with open(os.path.join(root, path), 'w', encoding='utf-8') as f:
                f.write(content)

        cbor = 'lang/scala/core/src/main/scala/xyz/kd5ujc/core/Cbor.scala'
        git(root, 'init', '-q', '-b', 'main')
        write(cbor, 'object Cbor {\n\n  def decode = 2\n  def check = 3\n}\n')
        write('docs/p.md', '| encode | `Cbor.scala:2` | decode `Cbor.scala:3` |\n'
              '| check | the check | `Cbor.scala:4` |\n')
        git(root, 'add', '-A')
        git(root, *IDENTITY, 'commit', '-q', '-m', 'base')
        base = revision(root, 'HEAD')
        write(cbor, 'object Cbor {\n  def encode = 1\n\n  def decode = 2\n  def check = 3\n}\n')
        write('docs/p.md', '| encode | `Cbor.scala:2` | decode `Cbor.scala:4` |\n'
              '| check | the check, renamed | `Cbor.scala:4` |\n')
        run = follow(root, base)
        got = [(r.citation.line, r.citation.text, r.outcome, pairing_of(r), severity(r)) for r in run.results]
        assert got == [(1, 'Cbor.scala:2', Follow.WRONG_AT_BASE, Pairing.SAME_LINE, Severity.WARNING),
                       (1, 'Cbor.scala:4', Follow.EDITED, None, Severity.SILENT),
                       (2, 'Cbor.scala:4', Follow.SHIFTED, Pairing.REWORDED, Severity.ERROR)], got
        assert run.results[0].at_base == NotCode(parse('docs/p.md', '| encode | `Cbor.scala:2` |')[0], cbor, 2,
                                                 LineKind.BLANK), run.results[0].at_base
        assert follow_report(run, in_actions=False) == ([
            'error: docs/p.md:2: `Cbor.scala:4`: ' + cbor + ' moved it to 5: re-point it (--fix leaves a line this '
            'change edited); if it means what is now at 4 on purpose, write its path another way, which makes it a '
            'new citation',
            'warning: docs/p.md:1: `Cbor.scala:2`: failed its check at the base: check that it is right now',
            '1 edited, 1 wrong at base, 1 shifted'], True), follow_report(run, in_actions=False)
        assert not [r for r in follow(root, base, fix=True).results if is_fixed(r)]
        # the second row means decode now, on purpose: written another way, it is a new citation, checked as written
        write('docs/p.md', '| encode | `Cbor.scala:2` | decode `Cbor.scala:4` |\n'
              '| check | the check, renamed | `lang/scala/core/m/Cbor.scala:4` |\n')
        run = follow(root, base)
        assert [(r.outcome, severity(r)) for r in run.results][2] == (Follow.EDITED, Severity.SILENT), run.results
        assert not follow_report(run, in_actions=False)[1]


def selftest_follow_cases():
    """
    Follow end to end, from a base commit to the working tree, then with --fix, then again: a citation wrong at the
    base is a warning when it passes now (W1-W3) and an error when it does not (W4); a cited line a formatter split is
    a warning (F3, F5); a cited line edited in place is a warning wherever else its old text went (E1, G1), and so is
    one rewritten with the line before it (M2), each naming where its exact text is now; a cited line rewritten with the
    lines around it, a line like it left there, is a warning naming where its exact text is now, in its hunk (C1: a
    regenerated file's hunk past git's cost cutoff, as at becbadc90b's codec_errors_gen.go:2083) or elsewhere in its
    file (C2: an impl moved below another, as at f950346ae1's error.rs:926), and when its check fails now, the error
    names it too (C3); a cited line removed whose text another hunk wrote at its own number is a warning (A1, as at
    8e8c9f5d0d's error.ts:234); one whose split-line search runs out is a warning that says so (U1); a cited line
    deleted whose text is on one line elsewhere is an error naming that line, which --fix does not apply, whether it
    moved with nothing else changed (M1, G2, E3) or now means other code (E2); a cited line that only shifted is an
    error --fix re-points (S); a citation part of which only moved while the rest has a warning is an error, naming
    both, that --fix re-points in part, leaving the warning (P1: a range whose first line moved and whose last was
    split; P2: two lines, one moved and one written again at its own number; P3: P1 with a line added above the split
    one in its hunk; P4: two lines, one moved and one split; P5: three lines, one moved and two joined into one). The
    tally names how each outcome was reported where that is not as its outcome is.
    """
    import tempfile
    lines = [f'value_{i} = combine(alpha, bravo);' for i in range(1, 31)]
    blank_10 = lines[:9] + [''] + lines[10:]
    scala = ('  def encodeWithin(value: CanonicalValue, limit: Int, depth: Int, path: Path): Either[TooLarge, '
             'FlatBytes] =')
    ts = '  expect(decode(encode(value), { maxDepth: 256, strict: true })).toEqual(value);'
    moved = lines[:9] + ['new_line_here();'] + lines[10:25] + [lines[9]] + lines[25:]
    near = lines[:8] + ['value_9 = combine(alpha, charlie);'] + lines[10:13] + [lines[9]] + lines[13:]
    # a bounds check in decode, cited at 11, with an encoder after it; a short line, cited at 11; a read, cited at 10
    pad = [f'// filler {i}' for i in range(1, 7)] + ['use crate::x;', '']

    def body(name, inner):
        return [f'fn {name}(input: &[u8], depth: usize) -> Result<Value, Error> {{', '    let mut out = Vec::new();',
                *inner, '    Ok(build(out))', '}']
    check = '    if depth > MAX_DEPTH { return Err(Error::TooDeep(depth)); }'
    edited = '    if depth >= MAX_DEPTH { return Err(Error::TooDeep { depth, max: MAX_DEPTH }); }'
    decode = body('decode', [check, '    out.push(read(input)?);'])
    encode = body('encode', ['    out.push(write(input)?);'])
    bounds = pad + decode + [''] + encode
    copied = pad + body('decode', [edited, decode[3]]) + [''] + body('encode', [check, encode[2]])
    moved_away = pad + body('decode', [decode[3]]) + [''] + body('encode', [check, encode[2]])
    reordered = pad + encode + [''] + decode
    reader = ['fn decode(r: &mut Reader) -> Result<Value> {', '    let tag = r.byte()?;', '    Ok(out)', '}', '',
              'fn encode(v: &Value) -> Vec<u8> {', '    let mut w = Writer::new();', '    w.finish()', '}']
    returned = (reader[:2] + ['    Ok(Value::from(tag))'] + reader[3:7]
                + ['    let out = w.finish();', '    Ok(out)', '}'])
    ordered = reader[:2] + ['    let len = r.varint()?;', '    check_len(len)?;'] + reader[2:]
    swapped = ordered[:1] + [ordered[2], ordered[1]] + ordered[3:]
    assert (bounds[10], copied[17], moved_away[16], reordered[16]) == (check, check, check, check)
    assert (pad + reader)[10] == (pad + returned)[16] == '    Ok(out)'
    assert (pad + ordered)[9] == (pad + swapped)[10] == '    let tag = r.byte()?;'

    def run(before, after, cited, now=None):
        with tempfile.TemporaryDirectory() as root:
            def write(path, content):
                with open(os.path.join(root, path), 'w', encoding='utf-8') as f:
                    f.write(''.join(line + '\n' for line in content))
            git(root, 'init', '-q', '-b', 'main')
            write('a.rs', before)
            write('d.md', [f'See `a.rs:{cited}`.'])
            git(root, 'add', '-A')
            git(root, *IDENTITY, 'commit', '-q', '-m', 'base')
            base = revision(root, 'HEAD')
            write('a.rs', after)
            if now is not None:
                write('d.md', [f'See `a.rs:{now}`.'])

            def report(fix):
                got, failed = follow_report(follow(root, base, fix), in_actions=False)
                return failed, [ln.replace(base, 'BASE') for ln in got]
            plain, written = report(False), WorkTree(root).read('d.md')
            fixing, doc = report(True), WorkTree(root).read('d.md')
            # follow reads only the repository, so where --fix wrote nothing a run again is the first run (U1's search
            # runs its budget out, a second a run)
            return plain, fixing, report(False) if doc != written else plain, doc

    def elsewhere(cited, now):
        return (True, [f'error: d.md:1: `a.rs:{cited}`: a.rs deleted or replaced the cited line, and its text is now '
                       f'on line {now}: if it means the same code there, re-point it; if it still means the line at '
                       f'{cited}, write its path another way, which makes it a new citation', '1 moved elsewhere'])
    def edited(cited, now):
        return (False, [f'warning: d.md:1: `a.rs:{cited}`: a.rs changed a cited line, and its exact text is now also '
                        f'on line {now}: if it moved there, re-point it; if not, check that it still holds',
                        '1 modified'])

    rewritten = (False, ['warning: d.md:1: `a.rs:{}`: a.rs changed a cited line and rewrote the lines around it: '
                         'check that it still holds', '1 rewritten'])

    def also(cited, now):
        return (False, [f'warning: d.md:1: `a.rs:{cited}`: a.rs changed a cited line and rewrote the lines around it, '
                        f'and its exact text is now also on line {now}: if it moved there, re-point it; if not, check '
                        'that it still holds', '1 rewritten'])

    # C1: a regenerated Go file, shrunk from becbadc90b's codec_errors_gen.go: so many new short lines that git's
    # diff stops looking for the shortest edit, and writes the cited function's first line again in the hunk that
    # removes it, beside another function's like it
    go = 'func DecodeJsonDecoderPath(v Value) (JsonDecoderPath, error) {'
    lower, upper = ('\t\tf2, err := Uint64In{Lo: 0, Hi: 9223372036854775807}.Encode(e.' + f + ', inner)'
                    for f in ('Lower', 'Upper'))
    generated = ['}', '', lower, upper, go]
    regenerated = (['', '}', '', lower, upper] + ['', '}'] * 300
                   + ['func DecodeJsonDecoderKind(v Value) (JsonDecoderKind, error) {', go] + ['', '}'] * 3)
    # C2: f950346ae1's error.rs: the Display impl moved below an impl that gained a method; git pairs the cited first
    # line with the impl's, like it
    enum = ['pub enum Reason {', '    Empty,', '    Hex,', '    Width(u64),', '}', '']
    display = ['impl fmt::Display for Reason {', "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {",
               '        match self {', '            Self::Empty => f.write_str("empty"),',
               '            Self::Hex => f.write_str("hex"),', '            Self::Width(n) => write!(f, "width {n}"),',
               '        }', '    }', '}', '']
    source = ['impl Reason {', "    fn source(&self) -> Option<&(dyn Error + 'static)> {", '        match self {',
              '            Self::Empty', '            | Self::Hex', '            | Self::Width(_) => None,',
              '        }', '    }', '}']
    view = ['impl Reason {', '    /// The wire view.', '    pub fn view(&self) -> views::Reason {',
            '        use views::Reason as W;', '        match self {', '            Self::Empty => W::Empty,',
            '            Self::Hex => W::Hex,', '            Self::Width(n) => W::Width { n: *n },', '        }',
            '    }', '']
    impls = enum + display + source
    viewed = enum + view + source[1:] + [''] + display[:-1]
    # C3: the same, a line shorter above it, so that the cited number names a comment now
    shorter = enum[:3] + enum[4:] + view + source[1:] + [''] + display[:-1]
    # A1: 8e8c9f5d0d's error.ts: the cited guard moved above two helpers it now serves, to its own number
    guards = ['import { isRevokedProxy } from "./proxy";', '', '/** A size: a safe integer, 0 or more. */',
              'const isSize = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0;',
              'const upTo255 = (x: unknown): x is number => isSize(x) && x <= 255;',
              'const isObjectToRead = (x: unknown): x is object => typeof x === "object" && x !== null '
              '&& !isRevokedProxy(x);',
              '', 'export const decode = (x: unknown) => isObjectToRead(x) && upTo255(x);']
    hoisted = guards[:2] + ['/** An object (not a revoked Proxy) to read fields of. */', '// read guards first',
                            '// then sizes', guards[5]] + guards[2:5] + guards[6:]
    # U1: b380b84eca's jlvm_errors.rs: a long generated match line rewritten into hundreds of short lines
    sites = ['var', 'if', 'and', 'or', 'not', 'let', 'map', 'filter', 'fold', 'sum', 'size', 'keys', 'values', 'get']
    long_line = ('    match c::select_alternative(value, &[], &["'
                 + '", "'.join(sites[k % len(sites)] for k in range(200)) + '"])')
    arms = ['fn site(value: &Value) -> Result<Site, Error> {', long_line, '}']
    expanded = arms[:1] + [f'        "{sites[k % len(sites)]}" => Ok(Site::S{k}),' for k in range(300)] + arms[2:]

    def at(expected, cited):
        return expected[0], [expected[1][0].format(cited)] + expected[1][1:]

    cases = {
        'W1': (blank_10, ['n1();', 'n2();'] + blank_10, 10, (False, [
            'warning: d.md:1: `a.rs:10`: failed its check at the base: check that it is right now',
            '1 wrong at base'])),
        'W2': (lines, lines + ['x1();', 'x2();', 'x3();', 'x4();'], 33, (False, [
            'warning: d.md:1: `a.rs:33`: failed its check at the base: check that it is right now',
            '1 wrong at base'])),
        'W3': (blank_10, blank_10[:8] + ['qq();', 'zz();'] + blank_10[10:], 10, (False, [
            'warning: d.md:1: `a.rs:10`: failed its check at the base: check that it is right now',
            '1 wrong at base'])),
        'W4': (blank_10, blank_10 + ['tail();'], 10, (True, [
            'error: d.md:1: `a.rs:10`: a.rs:10 is a blank line: re-point it', '1 wrong at base (error)'])),
        'F3': (lines[:9] + [scala] + lines[10:],
               lines[:9] + ['  def encodeWithin(', '      value: CanonicalValue,', '      limit: Int,',
                            '      depth: Int,', '      path: Path', '  ): Either[TooLarge, FlatBytes] ='] + lines[10:],
               10, at(rewritten, 10)),
        'F5': (lines[:9] + [ts] + lines[10:],
               lines[:9] + ['  expect(', '    decode(encode(value), {', '      maxDepth: 256,', '      strict: true,',
                            '    }),', '  ).toEqual(value);'] + lines[10:], 10, at(rewritten, 10)),
        'E1': (bounds, copied, 11, edited(11, 18)),
        'G1': (pad + reader, pad + returned, 11, edited(11, 17)),
        'M2': (lines, near, 10, also(10, 13)),
        'C1': (generated, regenerated, 5, also(5, 607)),
        'C2': (impls, viewed, 7, also(7, 27)),
        'C3': (impls, shorter, 7, (True, [
            'error: d.md:1: `a.rs:7`: a.rs:7 is a comment; its exact text is now on line 26: re-point it',
            '1 rewritten (error)'])),
        'A1': (guards, hoisted, 6, (False, [
            'warning: d.md:1: `a.rs:6`: a.rs removed the cited line and wrote its text again at its own number: check '
            'that it still means the same code; if not, re-point it', '1 written again'])),
        'U1': (arms, expanded, 2, (False, [
            'warning: d.md:1: `a.rs:2`: a.rs removed or rewrote a cited line, and could not tell whether a line like '
            'it remains: check that it still holds', '1 undecided'])),
        'M1': (lines, moved, 10, elsewhere(10, 26)),
        'G2': (pad + ordered, pad + swapped, 10, elsewhere(10, 11)),
        'E3': (bounds, reordered, 11, elsewhere(11, 17)),
        'E2': (bounds, moved_away, 11, elsewhere(11, 17)),
    }
    usage = ' '.join(__doc__.split())
    assert f'more than {JOIN_WINDOW + 1} lines' in usage and f'within {JOIN_WINDOW} lines' in usage
    two = ((Span(3, 3), Span(9, 9)), (Span(5, 5), Span(12, 12)))
    assert found_elsewhere(two) == 'cited lines, and their text is now on line 9 (was 3), line 12 (was 5)'
    assert also_at(two) == ', and the exact text of cited lines is now also on line 9 (was 3), line 12 (was 5)'
    assert now_on(two) == '; the exact text of cited lines is now on line 9 (was 3), line 12 (was 5)'
    args, cited = (None, None, None, 'a.rs'), (Span(3, 3), Span(5, 5))
    assert describe(WrittenAgain(*args, ((Span(3, 3), Span(3, 3)), (Span(5, 5), Span(5, 5))))) == (
        'a.rs removed cited lines and wrote their text again at their own numbers')
    undecided = Undecided(*args, ((Span(5, 5), Span(30, 30)),))
    assert (describe(undecided), remedy(undecided, 'BASE')) == (
        'a.rs removed or rewrote a cited line, and could not tell whether a line like it remains, and its exact text '
        'is now also on line 30', 'if it moved there, re-point it; if not, check that it still holds')
    # a citation of several spans has its worst span's outcome, MODIFIED, WRITTEN_AGAIN, UNDECIDED and ELSEWHERE each
    # worse than the one before, naming the copies of the spans with that outcome only
    M = SpanMove
    for moves, expected in (
            ((M(Move.MODIFIED, None, Span(20, 20)), M(Move.WRITTEN_AGAIN, None, Span(5, 5))),
             WrittenAgain(*args, ((Span(5, 5), Span(5, 5)),))),
            ((M(Move.WRITTEN_AGAIN, None, Span(3, 3)), M(Move.UNDECIDED, None, Span(30, 30))),
             Undecided(*args, ((Span(5, 5), Span(30, 30)),))),
            ((M(Move.UNDECIDED, None, Span(30, 30)), M(Move.ELSEWHERE, None, Span(40, 40))),
             MovedElsewhere(*args, ((Span(5, 5), Span(40, 40)),))),
            ((M(Move.MODIFIED, None, Span(20, 20)), M(Move.MODIFIED, None, Span(25, 25))),
             Rewritten(*args, ((Span(3, 3), Span(20, 20)), (Span(5, 5), Span(25, 25))))),
            ((M(Move.KEPT, Span(3, 3)), M(Move.MODIFIED, Span(5, 5), Span(25, 25))),
             Modified(*args, ((Span(5, 5), Span(25, 25)),)))):
        assert combined(args, cited, moves) == expected, (moves, combined(args, cited, moves))
    # a span moved, unchanged or changed, beside one with no place: PARTLY_MOVED, naming each, with the warning that
    # stands once what moved is re-pointed; unless a span is deleted, which fails as that
    shifted, unplaced = M(Move.SHIFTED, Span(4, 4)), M(Move.MODIFIED, None, Span(20, 20))
    rest = Rewritten(*args, ((Span(5, 5), Span(20, 20)),))
    for moves, expected in (
            ((shifted, unplaced), PartlyMoved(*args, (Span(4, 4), Span(5, 5)),
                                              (SpanShift(Shift.LINES, Span(3, 3), Span(4, 4)),), (Span(5, 5),), rest)),
            ((M(Move.MODIFIED, Span(4, 4)), M(Move.UNDECIDED, None)), PartlyMoved(
                *args, (Span(4, 4), Span(5, 5)), (SpanShift(Shift.CHANGED, Span(3, 3), Span(4, 4)),), (Span(5, 5),),
                Undecided(*args))),
            ((M(Move.WRITTEN_AGAIN, None, Span(3, 3)), M(Move.INTERIOR, Span(7, 7))), PartlyMoved(
                *args, (Span(3, 3), Span(7, 7)), (SpanShift(Shift.CHANGED, Span(5, 5), Span(7, 7)),), (Span(3, 3),),
                WrittenAgain(*args, ((Span(3, 3), Span(3, 3)),)))),
            ((shifted, M(Move.DELETED, None)), Deleted(*args)),
            ((shifted, M(Move.ELSEWHERE, None, Span(40, 40))), MovedElsewhere(*args, ((Span(5, 5), Span(40, 40)),))),
            ((shifted, M(Move.MODIFIED, Span(5, 5))), MovedAndModified(*args, (Span(4, 4), Span(5, 5)))),
            ((shifted, M(Move.KEPT, Span(5, 5))), Shifted(*args, (Span(4, 4), Span(5, 5))))):
        assert combined(args, cited, moves) == expected, (moves, combined(args, cited, moves))
    # two spans put on one place are one: cited lines joined into one
    joined = M(Move.MODIFIED, None, toward=Span(20, 20))
    assert combined(args, (Span(3, 3), Span(5, 5), Span(6, 6)), [shifted, joined, joined]) == PartlyMoved(
        *args, (Span(4, 4), Span(20, 20)), (SpanShift(Shift.LINES, Span(3, 3), Span(4, 4)),), (Span(5, 5), Span(6, 6)),
        Rewritten(*args))
    assert combined(args, (Span(3, 8),), [M(Move.UNDECIDED, None, None, RangeEnd.LAST, Span(3, 10))]) == (
        PartlyMoved(*args, (Span(3, 10),), (SpanShift(Shift.LAST_LINE, Span(3, 8), Span(3, 10)),), (Span(3, 8),),
                    Undecided(*args)))
    # one whose moved span changed is not --fix's: it says to check it, and what moved where
    written = Citation('d.md', 1, 1, 9, 'a.rs', None, cited)
    carried_from = Carried(written, Pairing.UNTOUCHED)
    changed = PartlyMoved(written, None, carried_from, 'a.rs', (Span(4, 4), Span(5, 5)),
                          (SpanShift(Shift.CHANGED, Span(3, 3), Span(4, 4)),), (Span(5, 5),),
                          Undecided(written, None, carried_from, 'a.rs'))
    assert not changed.fixable and not fixable(changed) and fixable(dataclasses.replace(
        changed, shifts=(SpanShift(Shift.FIRST_LINE, Span(3, 3), Span(4, 4)),)))
    assert describe(changed) == ('a.rs moved 3 to 4 (changed); at 5, a.rs removed or rewrote a cited line, and could '
                                 'not tell whether a line like it remains'), describe(changed)
    assert remedy(changed, 'BASE') == ('re-point what moved by hand, checking what changed, and answer for the whole '
                                       'citation; then check that it still holds')
    assert remedy(dataclasses.replace(changed, shifts=(SpanShift(Shift.LINES, Span(3, 3), Span(4, 4)),),
                                      carried=Carried(written, Pairing.REWORDED)), 'BASE') == (
        're-point what moved by hand and answer for the whole citation (--fix leaves a line this change edited); then '
        'check that it still holds')
    assert render_shifts((SpanShift(Shift.LAST_LINE, Span(3, 8), Span(3, 10)),
                          SpanShift(Shift.LINES, Span(12, 12), Span(14, 14)))) == 'the last line of 3-8 to 10, 12 to 14'
    assert RACE_ACTION[Follow.PARTLY_MOVED] == 'moved and changed the cited code'
    for name, (before, after, cited, expected) in cases.items():
        plain, fixing, again, doc = run(before, after, cited)
        assert plain == fixing == again == expected and doc == f'See `a.rs:{cited}`.\n', (name, plain, fixing,
                                                                                            again, doc)
    plain, fixing, again, doc = run(lines, ['n1();', 'n2();'] + lines, 10)
    assert plain == (True, ['error: d.md:1: `a.rs:10`: a.rs moved it to 12: run `tools/docs/citations.py follow BASE '
                            '--fix`, or re-point it', '1 shifted']), plain
    assert fixing == (False, ['d.md:1: `a.rs:10`: a.rs moved it to 12 (fixed)', '1 shifted (fixed)']), fixing
    assert (again, doc) == ((False, ['1 edited']), 'See `a.rs:12`.\n'), (again, doc)
    verify = ['fn verify(sig: &Sig, key: &Key) -> bool {', '    let digest = hash(sig.message());',
              '    let point = key.mul(sig.scalar());', '    point.x() == sig.r() && digest.len() == 32', '}']
    # P1's base numbers name a blank line now, and the numbers --fix writes pass the check. A span with no place goes
    # on the lines most like it, grown from the line or run like it nearest its place, a range's last end on their last
    # line, else where the lines before it in its hunk put it: P3's range's last line was split below a line added
    # before it, at 13, and its pieces end at 15; P4's line 14, split below two lines added at the top, goes to 16,
    # its first piece, not its old number; P5's 13 and 14, joined into one line, go to it once
    split_end = ['// a'] + pad + verify[:3] + ['    point.x() == sig.r()', '        && digest.len() == 32', '}']
    traced = split_end[:12] + ['    trace!("verify");'] + split_end[12:]
    values = [f'value_{i} = combine(alpha_{i}, bravo, charlie_{i});' for i in range(1, 31)]
    split_14 = (['n1();', 'n2();'] + values[:13] + ['value_14 = combine(', '    alpha_14,', '    bravo,',
                                                    '    charlie_14,', ');'] + values[14:])
    joined = ['n1();', 'n2();'] + values[:12] + [f'{values[12]} {values[13]}'] + values[14:]
    assert (traced[13], traced[14], split_14[15]) == ('    point.x() == sig.r()', '        && digest.len() == 32',
                                                      'value_14 = combine(')
    fix = ('run `tools/docs/citations.py follow BASE --fix` to re-point what moved and keep the warning on the rest, '
           'or re-point it by hand and answer for the whole citation; then ')
    rewrote, holds = 'a.rs changed a cited line and rewrote the lines around it', 'check that it still holds'
    for name, (before, after, cited, moved, unplaced, now, warning, remedy_now, tally) in {
            'P1': (pad + verify, split_end, '9-12', 'the first line of 9-12 to 10', '9-12', '10-14', rewrote, holds,
                   '1 rewritten'),
            'P2': (guards, hoisted, '6, 8', '8 to 11', '6', '6, 11',
                   'a.rs removed the cited line and wrote its text again at its own number',
                   'check that it still means the same code; if not, re-point it', '1 written again'),
            'P3': (pad + verify, traced, '9-12', 'the first line of 9-12 to 10', '9-12', '10-15', rewrote, holds,
                   '1 rewritten'),
            'P4': (values, split_14, '5, 14', '5 to 7', '14', '7, 16', rewrote, holds, '1 rewritten'),
            'P5': (values, joined, '5, 13, 14', '5 to 7', '13, 14', '7, 15', rewrote, holds, '1 rewritten')}.items():
        plain, fixing, again, doc = run(before, after, cited)
        assert plain == (True, [f'error: d.md:1: `a.rs:{cited}`: a.rs moved {moved}; at {unplaced}, {warning}: '
                                f'{fix}{remedy_now}', '1 partly moved']), (name, plain)
        stands = f'warning: d.md:1: `a.rs:{now}`: {warning}: {remedy_now}'
        assert fixing == (False, [f'd.md:1: `a.rs:{cited}`: a.rs moved {moved} (fixed: {now})', stands,
                                  '1 partly moved (fixed)']), (name, fixing)
        assert (again, doc) == ((False, [stands, tally]), f'See `a.rs:{now}`.\n'), (name, again, doc)
    # renumbered by hand as --fix would, P2's warning stands; renumbered otherwise, it is the change's citation
    p2 = ('warning: d.md:1: `a.rs:6, 11`: a.rs removed the cited line and wrote its text again at its own number: '
          'check that it still means the same code; if not, re-point it')
    for now, expected in (('6, 11', [p2, '1 written again']), ('6, 9', ['1 edited'])):
        assert run(guards, hoisted, '6, 8', now)[0] == (False, expected), (now, run(guards, hoisted, '6, 8', now))


def selftest_races():
    import io
    import tempfile
    with tempfile.TemporaryDirectory() as root:
        def write(path, content):
            os.makedirs(os.path.dirname(os.path.join(root, path)) or root, exist_ok=True)
            with open(os.path.join(root, path), 'w', encoding='utf-8') as f:
                f.write(content)

        def commit(message, at=None):
            if at is not None:
                git(root, 'checkout', '-q', '--detach', at)
            git(root, 'add', '-A')
            git(root, *IDENTITY, 'commit', '-q', '-m', message)
            return revision(root, 'HEAD')

        def merge(onto, side, *flags):
            """side merged onto onto, as a merge commit, checked out."""
            git(root, 'checkout', '-q', '--detach', onto)
            git(root, *IDENTITY, 'merge', '-q', '--no-ff', *flags, '-m', 'merge', side)
            return revision(root, 'HEAD')

        def run(onto, head):
            """A pull request's run: head merged onto onto, followed and raced from it. -> (follow fails, races)"""
            merged = merge(onto, head)
            _, follow_fails = follow_report(follow(root, onto), in_actions=False)
            found = races(root, onto)
            got = [(race.result.citation.doc, race.result.citation.text, race.result.outcome, race.site, race.merge)
                   for race in found.races]
            return merged, follow_fails, got, found

        code = ''.join(f'let code_{i} = {i};\n' for i in range(1, 21))
        git(root, 'init', '-q', '-b', 'main')
        write('code.rs', code)
        write('other.rs', ''.join(f'let other_{i} = {i};\n' for i in range(1, 21)))
        write('docs/a.md', 'A cites `code.rs:5`.\n')
        t0 = commit('base')
        # A: two lines at the top of code.rs, and its own citation re-pointed. B: a citation of code.rs:10, from t0.
        # C: a citation of other.rs, which nothing else changes.
        write('code.rs', 'let top_1 = 0;\nlet top_2 = 0;\n' + code)
        write('docs/a.md', 'A cites `code.rs:7`.\n')
        a = commit('A')
        git(root, 'checkout', '-q', '--detach', t0)
        write('docs/b.md', 'B cites `code.rs:10`.\n')
        b = commit('B')
        git(root, 'checkout', '-q', '--detach', t0)
        write('docs/c.md', 'C cites `other.rs:3`.\n')
        c = commit('C')
        moved = Follow.SHIFTED

        # A lands, then B's pull request runs: follow checks B's citation as written, and the race is B's
        t1 = merge(t0, a)
        head, follow_fails, got, found = run(t1, b)
        assert not follow_fails and got == [('docs/b.md', 'code.rs:10', moved, Site.PULL_REQUEST, head)], got
        assert found.merges == (head,) and found.base == t1, found
        lines, failing = race_report(found, in_actions=False)
        assert failing and lines == [
            'error: docs/b.md:1: `code.rs:10`: code.rs moved it to 12; the target moved the cited code since this '
            'branch was based: update the branch and re-point it',
            f'merge commits after {t1[:12]}: 1; citations reported: 1'], lines
        assert race_report(found, in_actions=True)[0][0].startswith('::error file=docs/b.md,line=1::docs/b.md:1: ')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert main(['races', t1], cwd=root) == 1
        assert out.getvalue() == '\n'.join(race_report(found, in_actions())[0]) + '\n', out.getvalue()

        # B lands, then A's pull request runs: follow carries B's citation through A, and there is no race
        t1b = merge(t0, b)
        head, follow_fails, got, _ = run(t1b, a)
        assert follow_fails and got == [], got
        assert [(r.citation.doc, r.outcome) for r in follow(root, t1b).results if severity(r) != Severity.SILENT] == [
            ('docs/b.md', moved)]

        # a citation its side wrote past the end of its file, which the target's lines bring into range: no race, as
        # it was never right on its side; follow checks it as written
        write('docs/b2.md', 'B2 cites `code.rs:21`.\n')
        b2 = commit('B2', at=t0)
        head, follow_fails, got, _ = run(t1, b2)
        assert not follow_fails and got == [], got

        # integration: A and B merged into one branch, then a commit that is no merge, the branch merged onto t0.
        # follow sees A's and B's citations as written; races finds B's at the merge whose other side moved its code,
        # whichever side each was on
        for first, second, raced_at in ((a, b, 1), (b, a, 1)):
            m1 = merge(t0, first)
            m2 = merge(m1, second)
            write('proof.bin', f'{first}{second}\n')
            tip = commit('re-prove')
            head, follow_fails, got, found = run(t0, tip)
            assert not follow_fails and got == [('docs/b.md', 'code.rs:10', moved, Site.BRANCH, m2)], (first, got)
            assert sorted(found.merges) == sorted((head, m2, m1)), found.merges
            assert race_report(found, in_actions=False)[0][0] == (
                'error: docs/b.md:1: `code.rs:10`: code.rs moved it to 12; the other side of merge '
                f'{m2[:12]} moved the cited code: re-point it')
        # the same, with the trailing commit re-pointing B's citation: nothing is wrong now
        m2 = merge(merge(t0, a), b)
        write('docs/b.md', 'B cites `code.rs:12`.\n')
        tip = commit('re-point')
        head, follow_fails, got, _ = run(t0, tip)
        assert not follow_fails and got == [], got

        # behind: the target moved code since C was based, even its own cited code without re-pointing it; C cites
        # none of it and passes
        write('code.rs', 'let top_0 = 0;\nlet top_1 = 0;\nlet top_2 = 0;\n' + code)
        t2 = commit('target moves its own cited code', at=t1)
        head, follow_fails, got, found = run(t2, c)
        assert not follow_fails and got == [] and found.merges == (head,), got
        with contextlib.redirect_stdout(io.StringIO()):
            assert main(['races', t2], cwd=root) == 0
        # C updated by merging t1 before the target moved again: what the target's side wrote is not C's either
        updated = merge(c, t1)
        head, follow_fails, got, found = run(t2, updated)
        assert not follow_fails and got == [] and sorted(found.merges) == sorted((head, updated)), got

        # B updated by merging t1 into it, citation left: the race is at that merge; re-pointed after it, none
        updated = merge(b, t1)
        head, follow_fails, got, _ = run(t1, updated)
        assert not follow_fails and got == [('docs/b.md', 'code.rs:10', moved, Site.BRANCH, updated)], got
        write('docs/b.md', 'B cites `code.rs:12`.\n')
        repointed = commit('re-point', at=updated)
        head, follow_fails, got, _ = run(t1, repointed)
        assert not follow_fails and got == [], got

        # the target renamed the file C cites since C was based, or an integration branch merged C after a side that
        # deleted it: each race names what the other side did
        git(root, 'checkout', '-q', '--detach', t0)
        git(root, 'mv', 'other.rs', 'renamed.rs')
        renamer = commit('rename other.rs')
        head, follow_fails, got, found = run(renamer, c)
        assert follow_fails and got == [('docs/c.md', 'other.rs:3', Follow.FILE_MOVED, Site.PULL_REQUEST, head)], got
        assert race_report(found, in_actions=False)[0][0] == (
            'error: docs/c.md:1: `other.rs:3`: other.rs moved to renamed.rs; the target renamed the cited file since '
            'this branch was based: update the branch and re-point it')
        git(root, 'checkout', '-q', '--detach', t0)
        git(root, 'rm', '-q', 'other.rs')
        deleter = commit('delete other.rs')
        m2 = merge(merge(t0, deleter), c)
        head, follow_fails, got, found = run(t0, m2)
        assert follow_fails and got == [('docs/c.md', 'other.rs:3', Follow.FILE_DELETED, Site.BRANCH, m2)], got
        assert race_report(found, in_actions=False)[0][0] == (
            f'error: docs/c.md:1: `other.rs:3`: other.rs was deleted; the other side of merge {m2[:12]} deleted the '
            'cited file: re-point it')

        # the target hoisted the line B cites above three lines that now use it, to its own number: a warning naming
        # what the target did
        git(root, 'checkout', '-q', '--detach', t0)
        rows = code.splitlines()
        write('code.rs', ''.join(row + '\n' for row in rows[:6] + ['let a = 0;', 'let b = 0;', 'let c = 0;', rows[9]]
                                 + rows[6:9] + rows[10:]))
        hoister = commit('hoist code_10')
        head, follow_fails, got, found = run(hoister, b)
        assert not follow_fails and got == [('docs/b.md', 'code.rs:10', Follow.WRITTEN_AGAIN, Site.PULL_REQUEST,
                                             head)], got
        assert race_report(found, in_actions=False) == ([
            'warning: docs/b.md:1: `code.rs:10`: code.rs removed the cited line and wrote its text again at its own '
            'number; the target removed and wrote again the cited line since this branch was based: check that it '
            'still holds', f'merge commits after {hoister[:12]}: 1; citations reported: 1'], False)

        # a side whose --fix put a split line on its first piece below two lines added at the top, 16, merged with
        # one adding three lines above it: the race carries the numbers --fix wrote, to 19; re-pointed so, follow
        # recognizes --fix's numbers and the warning stands
        git(root, 'checkout', '-q', '--detach', t0)
        values = [f'let value_{i} = combine(alpha_{i}, bravo, charlie_{i});' for i in range(1, 21)]
        write('split.rs', ''.join(row + '\n' for row in values))
        write('docs/s.md', 'S cites `split.rs:5, 14`.\n')
        s0 = commit('cite split.rs')
        write('split.rs', ''.join(row + '\n' for row in ['n1();', 'n2();'] + values[:13] + [
            'let value_14 = combine(', '    alpha_14,', '    bravo,', '    charlie_14,', ');'] + values[14:]))
        fixed = follow_report(follow(root, s0, True), in_actions=False)
        assert fixed == ([
            'docs/s.md:1: `split.rs:5, 14`: split.rs moved 5 to 7 (fixed: 7, 16)',
            'warning: docs/s.md:1: `split.rs:7, 16`: split.rs changed a cited line and rewrote the lines around it: '
            'check that it still holds', '1 unchanged, 1 partly moved (fixed)'], False), fixed
        splitter = commit('split value_14, --fix')
        git(root, 'checkout', '-q', '--detach', s0)
        write('split.rs', ''.join(row + '\n' for row in values[:9] + ['m1();', 'm2();', 'm3();'] + values[9:]))
        adder = commit('add three lines')
        m2 = merge(merge(s0, splitter), adder)
        write('proof.bin', 'split\n')
        tip = commit('re-prove')
        head, follow_fails, got, found = run(s0, tip)
        assert not follow_fails and got == [('docs/s.md', 'split.rs:7, 16', moved, Site.BRANCH, m2)], got
        assert race_report(found, in_actions=False)[0][0] == (
            'error: docs/s.md:1: `split.rs:7, 16`: split.rs moved it to 7, 19; the other side of merge '
            f'{m2[:12]} moved the cited code: re-point it')
        write('docs/s.md', 'S cites `split.rs:7, 19`.\n')
        repointed = commit('re-point', at=tip)
        head, follow_fails, got, _ = run(s0, repointed)
        assert not follow_fails and got == [], got
        assert [(r.citation.doc, r.citation.text, r.outcome) for r in follow(root, s0).results
                if severity(r) != Severity.SILENT] == [('docs/s.md', 'split.rs:7, 19', Follow.REWRITTEN)]

        # a merge of unrelated histories has no fork point
        git(root, 'checkout', '-q', '--orphan', 'unrelated')
        git(root, 'rm', '-q', '-r', '-f', '.')
        write('z.md', 'unrelated\n')
        z = commit('unrelated')
        head = merge(t0, z, '--allow-unrelated-histories')
        try:
            races(root, t0)
        except NoForkPoint as failure:
            assert (failure.merge, failure.parent, failure.cause.status) == (head, z, 1), failure
        else:
            raise AssertionError('expected no fork point')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
        sys.exit()
    try:
        sys.exit(main(sys.argv[1:]))
    except Usage:
        sys.exit(__doc__.rsplit('usage: ', 1)[1].strip())
    except ToolFailure as failure:
        sys.exit(f'refused: {failure!r}')
