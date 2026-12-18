#!/usr/bin/env python3
"""tagmend - repair broken XML with evidence, consent, and a fidelity receipt.

A single-file, zero-dependency engine (stdlib only, Python >= 3.10) that:

  * audits broken or truncated XML (LLM output cut mid-tag, partial
    downloads, hand-edited configs, corrupt DOCX parts) against a
    30-code taxonomy XM-001..XM-030 and renders deterministic,
    evidence-cited Markdown + JSON reports;
  * repairs - only with explicit consent (--yes) - into a NEW file,
    never the original: fabricating the missing close tags a truncated
    document needs, closing unterminated CDATA/comment/PI/declaration
    constructs, fixing mismatched and stray close tags, quoting
    unquoted attribute values, escaping stray '&' and '<', and
    dropping duplicates with a citation for every dropped character;
  * accounts for every character of the original: kept verbatim,
    repaired (spans rewritten), dropped, or fabricated (inserted) -
    the receipt states the identity, so nothing vanishes silently;
  * never resolves entities: entity references are carried as data,
    and entity-expansion bombs (billion laughs) are detected by
    declaration-graph arithmetic - lengths are added, never expanded;
  * treats all XML content as untrusted data: instruction-shaped
    text inside comments/CDATA/PIs is flagged as data and never
    followed, credential-shaped values are masked in every surface.

Security posture: no network, no subprocess, no eval/exec, bounded
inputs that fail closed as REFUSE, atomic writes, read-only audit
(hash-proven in tests), and a stable exit-code contract.

Exit codes: 0 CLEAN / 1 findings / 2 REFUSE or usage / 3 consent
required (repair plan printed, nothing written) / 4 nothing safely
repairable.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field

VERSION = "1.0.0"

# ---------------------------------------------------------------- budgets
MAX_CHARS = 2 * 1024 * 1024      # 2 MiB of decoded text
MAX_LINES = 100_000
MAX_LINE = 16 * 1024
MAX_DEPTH = 128                   # XML nesting budget
EXPANSION_LIMIT = 1024 * 1024    # computed entity expansion (XM-028)
BOM = "\ufeff"

EXIT_CLEAN, EXIT_FINDINGS, EXIT_REFUSE = 0, 1, 2
EXIT_CONSENT, EXIT_NOT_REPAIRABLE = 3, 4

# ------------------------------------------------------------ masking
SECRET_PATTERNS = [re.compile(p) for p in (
    r"sk-ant-[A-Za-z0-9_\-]{16,}",
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"xox[baprs]-[A-Za-z0-9\-]{10,}",
    r"Bearer\s+[A-Za-z0-9._\-]{16,}",
    r"(?i)(api[_\-]?key|secret|token|password|passwd|credential)"
    r"[\"'\\s:=]+[A-Za-z0-9_\-./+]{12,}",
)]


def mask(text: str) -> str:
    """Mask credential-shaped content in every report surface."""
    for pat in SECRET_PATTERNS:
        text = pat.sub("***MASKED***", text)
    return text


INJECTION_PATTERNS = [re.compile(p) for p in (
    r"(?i)\bignore (all |any |the )?(previous|prior|above|earlier)\b",
    r"(?i)\bdisregard (all |the |your |any )?"
    r"(previous|prior|instructions|rules|prompts|guidelines)\b",
    r"(?i)\bsystem prompt\b",
    r"(?i)\byou are now\b",
    r"(?i)\bnew (instructions|directives)\b",
    r"(?i)\b(jailbreak|dan mode)\b",
    r"(?i)\boverride (all |your |any )?(instructions|rules|directives)\b",
    r"(?i)\breveal (your )?(system|hidden|secret) (prompt|instructions)\b",
    r"(?i)\bbegin (system )?instructions\b",
    r"(?i)\bupload|exfiltrate\b",  # foundry:ignore
)]


def looks_injected(text: str) -> bool:
    return any(p.search(text) for p in INJECTION_PATTERNS)


# ---------------------------------------------------------- taxonomy
TAXONOMY = [
    ("XM-001", "truncated-document", "HIGH",
     "input ends while at least one construct is still open"),
    ("XM-002", "unclosed-element", "HIGH",
     "element opened but never closed before end of input"),
    ("XM-003", "unclosed-cdata", "MED",
     "<![CDATA[ section without ]]>"),
    ("XM-004", "unclosed-comment", "MED",
     "<!-- comment without -->"),
    ("XM-005", "unclosed-pi", "MED",
     "<?target processing instruction without ?>"),
    ("XM-006", "unterminated-start-tag", "HIGH",
     "start-tag cut off by end of input before its >"),
    ("XM-007", "unterminated-declaration", "MED",
     "<!DOCTYPE / <!ENTITY declaration never finished"),
    ("XM-008", "mismatched-close-tag", "HIGH",
     "close tag names an element that is not open, or is cut off"),
    ("XM-009", "stray-close-tag", "MED",
     "close tag with no open elements at all"),
    ("XM-010", "improper-nesting", "HIGH",
     "close of an outer element while inner elements stay open"),
    ("XM-011", "multiple-roots", "HIGH",
     "second root-level element after the first ended"),
    ("XM-012", "top-level-text", "MED",
     "non-whitespace text outside the root element"),
    ("XM-013", "no-root-element", "HIGH",
     "no element anywhere in the document"),
    ("XM-014", "budget-exceeded", "REFUSE",
     "fail-closed budget: depth > 128, size > 2 MiB, or lines/line "
     "length over budget"),
    ("XM-015", "unescaped-ampersand", "MED",
     "bare & in text that starts no valid entity reference"),
    ("XM-016", "stray-open-angle", "MED",
     "< in text that starts no valid markup"),
    ("XM-017", "undeclared-entity", "MED",
     "&name; referenced but never declared"),
    ("XM-018", "invalid-character", "MED",
     "character not legal anywhere in XML 1.0"),
    ("XM-019", "malformed-entity-ref", "MED",
     "&-sequence shaped like a broken reference"),
    ("XM-020", "unquoted-attribute", "MED",
     "attribute value without quotes"),
    ("XM-021", "duplicate-attribute", "MED",
     "same attribute name twice in one start-tag"),
    ("XM-022", "malformed-attribute", "MED",
     "token inside a start-tag that is not name=\"value\""),
    ("XM-023", "missing-attr-separator", "MED",
     "attributes jammed together without whitespace"),
    ("XM-024", "angle-in-attribute", "HIGH",
     "literal < inside an attribute value"),
    ("XM-025", "bad-xml-decl", "MED",
     "XML declaration malformed or not at document start"),
    ("XM-026", "undeclared-prefix", "MED",
     "namespace prefix used with no xmlns in scope"),
    ("XM-027", "dtd-surface", "INFO",
     "DOCTYPE / internal subset present (entity surface)"),
    ("XM-028", "entity-bomb", "REFUSE",
     "computed entity expansion exceeds 1 MiB - never expanded"),
    ("XM-029", "external-entity", "HIGH",
     "external entity declared (SYSTEM/PUBLIC) - never resolved"),
    ("XM-030", "injection-content", "INFO",
     "instruction-shaped text flagged as data, never followed"),
]
CODE_INDEX = {c[0]: (c[1], c[2], c[3]) for c in TAXONOMY}

NAME_RE = re.compile(r"[A-Za-z_:][A-Za-z0-9._:\-]*")
ERE_NAME_RE = re.compile(r"&([A-Za-z_:][A-Za-z0-9._:\-]*)")
CHAR_REF_RE = re.compile(r"&#(x[0-9a-fA-F]+|[0-9]+);")
PREDEFINED = {"amp", "lt", "gt", "quot", "apos"}


def legal_xml_char(ch: str) -> bool:
    cp = ord(ch)
    return (cp in (0x09, 0x0A, 0x0D)
            or 0x20 <= cp <= 0xD7FF
            or 0xE000 <= cp <= 0xFFFD
            or 0x10000 <= cp <= 0x10FFFF)


def charref_cp(ref: str):
    """Code point of a character reference, or None if invalid."""
    body = ref[2:-1]
    try:
        cp = int(body[1:], 16) if body[0] in "xX" else int(body)
    except ValueError:
        return None
    if cp > 0x10FFFF:
        return None
    return cp


def escape_bare_amp(s: str) -> str:
    """Escape only the '&' that start no valid reference."""
    out, k, n = [], 0, len(s)
    while k < n:
        if s[k] == "&":
            m = ERE_NAME_RE.match(s, k)
            if m and s[m.end():m.end() + 1] == ";":
                out.append(s[k:m.end() + 1])
                k = m.end() + 1
                continue
            m2 = CHAR_REF_RE.match(s, k)
            if m2:
                out.append(s[k:m2.end()])
                k = m2.end()
                continue
            out.append("&amp;")
            k += 1
            continue
        out.append(s[k])
        k += 1
    return "".join(out)


def has_bare_amp(s: str) -> bool:
    k, n = 0, len(s)
    while k < n:
        if s[k] == "&":
            m = ERE_NAME_RE.match(s, k)
            if m and s[m.end():m.end() + 1] == ";":
                k = m.end() + 1
                continue
            m2 = CHAR_REF_RE.match(s, k)
            if m2:
                k = m2.end()
                continue
            return True
        k += 1
    return False


# ------------------------------------------------------------ findings
@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    line: int
    col: int
    message: str
    evidence: str
    repairable: bool


@dataclass
class Op:
    """A repair operation on a character span of the original."""
    kind: str          # INSERT | EDIT | DROP
    offset: int
    end: int           # exclusive; == offset for INSERT
    new: str           # replacement / inserted text
    code: str          # finding code that justifies the op
    label: str         # human description


@dataclass
class EntityInfo:
    declared: int = 0
    external: list = field(default_factory=list)
    computed_expansion: int = 0
    bomb: bool = False
    cycle: bool = False


@dataclass
class AuditResult:
    verdict: str = "CLEAN"           # CLEAN | BROKEN | REFUSE
    findings: list = field(default_factory=list)
    chars: int = 0
    lines: int = 0
    elements: int = 0
    max_depth: int = 0
    entities: EntityInfo = field(default_factory=EntityInfo)
    bom: bool = False


def _pos(text: str, line_starts: list, offset: int) -> tuple:
    line = bisect.bisect_right(line_starts, offset)
    col = offset - line_starts[line - 1] + 1
    return line, col


def _snippet(text: str, start: int, end: int, width: int = 42) -> str:
    seg = mask(text[start:end])       # mask before truncating, so a
    if len(seg) > width:              # windowed credential still masks
        seg = seg[:width] + "..."
    return seg.replace("\n", "\\n")


# ------------------------------------------------------------ tokenizer
def tokenize(text: str):
    """Scan the whole text into (events, findings, line_starts)."""
    n = len(text)
    events, findings, line_starts = [], [], [0]
    for k, ch in enumerate(text):
        if ch == "\n":
            line_starts.append(k + 1)

    def add(code, offset, message, span, repairable):
        line, col = _pos(text, line_starts, offset)
        findings.append(Finding(code, CODE_INDEX[code][1], line, col,
                                mask(message), _snippet(text, *span),
                                repairable))

    i = 0
    while i < n:
        if text[i] == "<":
            if text.startswith("<?", i):
                j = text.find("?>", i + 2)
                if j == -1:
                    add("XM-005", i, "processing instruction never "
                        "closed", (i, n), True)
                    events.append({"kind": "pi", "start": i, "end": n,
                                   "body": text[i + 2:], "closed": False})
                    i = n
                else:
                    body = text[i + 2:j]
                    ev = {"kind": "pi", "start": i, "end": j + 2,
                          "body": body, "closed": True}
                    m = re.match(r"\s*([A-Za-z_][\w.\-]*)", body)
                    if m and m.group(1).lower() == "xml":
                        ev["kind"] = "xmldecl"
                    events.append(ev)
                    i = j + 2
            elif text.startswith("<!--", i):
                j = text.find("-->", i + 4)
                if j == -1:
                    add("XM-004", i, "comment never closed", (i, n),
                        True)
                    events.append({"kind": "comment", "start": i,
                                   "end": n, "body": text[i + 4:],
                                   "closed": False})
                    i = n
                else:
                    events.append({"kind": "comment", "start": i,
                                   "end": j + 3, "body": text[i + 4:j],
                                   "closed": True})
                    i = j + 3
            elif text.startswith("<![CDATA[", i):
                j = text.find("]]>", i + 9)
                if j == -1:
                    add("XM-003", i, "CDATA section never closed",
                        (i, n), True)
                    events.append({"kind": "cdata", "start": i, "end": n,
                                   "body": text[i + 9:], "closed": False})
                    i = n
                else:
                    events.append({"kind": "cdata", "start": i,
                                   "end": j + 3, "body": text[i + 9:j],
                                   "closed": True})
                    i = j + 3
            elif text.startswith("</", i):
                m = NAME_RE.match(text, i + 2)
                if not m:
                    add("XM-008", i, "close tag without a valid name",
                        (i, min(n, i + 12)), False)
                    j = text.find(">", i + 2)
                    j = n if j == -1 else j + 1
                    events.append({"kind": "close", "start": i, "end": j,
                                   "name": None})
                    i = j
                else:
                    name = m.group(0)
                    j = text.find(">", m.end())
                    if j == -1:
                        add("XM-008", i, "close tag cut off by end of "
                            "input", (i, n), True)
                        events.append({"kind": "close", "start": i,
                                       "end": n, "name": name,
                                       "truncated": True})
                        i = n
                    else:
                        events.append({"kind": "close", "start": i,
                                       "end": j + 1, "name": name})
                        i = j + 1
            elif text.startswith("<!", i):
                i = _scan_decl(text, i, events, add)
            else:
                m = NAME_RE.match(text, i + 1)
                if not m:
                    add("XM-016", i, "'<' in text that starts no valid "
                        "markup (stray open angle)",
                        (i, min(n, i + 12)), True)
                    events.append({"kind": "stray_lt", "start": i,
                                   "end": i + 1})
                    i += 1
                else:
                    i = _scan_start(text, i, m, events, add)
        elif text[i] == "&":
            i = _scan_ref(text, i, events, add)
        else:
            j = i
            while j < n and text[j] not in "<&":
                j += 1
            events.append({"kind": "text", "start": i, "end": j})
            i = j
    return events, findings, line_starts


def _scan_ref(text, i, events, add):
    """Handle '&' at i: entity ref, char ref, or a trap."""
    n = len(text)
    m = ERE_NAME_RE.match(text, i)
    if m and text[m.end():m.end() + 1] == ";":
        events.append({"kind": "eref", "start": i, "end": m.end() + 1,
                       "name": m.group(1)})
        return m.end() + 1
    m2 = CHAR_REF_RE.match(text, i)
    if m2:
        cp = charref_cp(m2.group(0))
        if cp is None or not legal_xml_char(chr(cp)):
            add("XM-018", i, "character reference resolves to a "
                "character not legal in XML 1.0", (i, m2.end()), True)
        events.append({"kind": "eref", "start": i, "end": m2.end(),
                       "name": None, "charref": True})
        return m2.end()
    if m:
        add("XM-019", i, "reference name '" + m.group(1) +
            "' never terminated with ';'", (i, m.end()), True)
    elif text.startswith("&#", i):
        add("XM-019", i, "malformed character reference",
            (i, min(n, i + 10)), True)
    else:
        add("XM-015", i, "bare '&' in text (must be &amp;)",
            (i, min(n, i + 8)), True)
    events.append({"kind": "bad_amp", "start": i, "end": i + 1})
    return i + 1


def _scan_decl(text, i, events, add):
    """Scan a <!...> declaration, DOCTYPE with internal subset."""
    n = len(text)
    j = i + 2
    subset_start = subset_end = None
    quote = None
    depth = 0
    while j < n:
        c = text[j]
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "[":
            if subset_start is None:
                subset_start = j
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                subset_end = j
        elif c == ">" and depth <= 0:
            ev = {"kind": "doctype", "start": i, "end": j + 1,
                  "closed": True}
            if subset_start is not None:
                ev["subset"] = text[subset_start + 1:
                                    subset_end if subset_end is not None
                                    else n]
            events.append(ev)
            return j + 1
        j += 1
    add("XM-007", i, "declaration cut off by end of input", (i, n), True)
    ev = {"kind": "doctype", "start": i, "end": n, "closed": False,
          "subset_open": subset_start is not None and subset_end is None}
    if subset_start is not None:
        ev["subset"] = text[subset_start + 1:n]
    events.append(ev)
    return n


def _scan_start(text, i, name_match, events, add):
    """Scan a start-tag with attributes; i points at '<'."""
    n = len(text)
    name = name_match.group(0)
    j = name_match.end()
    attrs = []
    seen = {}
    unterminated = False
    cut = None                     # where the input cut the tag: quote|
                                    # eq | after_name | None
    while True:
        while j < n and text[j] in " \t\r\n":
            j += 1
        if j >= n:
            unterminated = True
            break
        c = text[j]
        if c == ">":
            j += 1
            break
        if c == "/" and text[j + 1:j + 2] == ">":
            j += 2
            events.append({"kind": "start", "start": i, "end": j,
                           "name": name, "attrs": attrs,
                           "self_closing": True, "closed": True})
            return j
        if c == "/" and text[j + 1:j + 2] != ">":
            add("XM-022", j, "stray '/' inside start-tag",
                (j, min(n, j + 6)), False)
            j += 1
            continue
        m = NAME_RE.match(text, j)
        if not m:
            k = j
            while k < n and text[k] not in " \t\r\n>":
                k += 1
            add("XM-022", j, "token in start-tag is not name=\"value\"",
                (j, max(k, j + 1)), False)
            j = max(k, j + 1)
            continue
        aname = m.group(0)
        astart = j
        seen[aname] = seen.get(aname, 0) + 1
        if seen[aname] == 2:
            add("XM-021", astart, "attribute '" + aname + "' appears "
                "again; the first value silently wins in most parsers",
                (astart, min(n, m.end() + 8)), True)
        k = m.end()
        while k < n and text[k] in " \t\r\n":
            k += 1
        if k >= n:
            unterminated = True
            cut = "after_name"
            j = k
            break
        if text[k] != "=":
            add("XM-022", astart, "attribute without '=' and value",
                (astart, m.end()), False)
            j = m.end()
            continue
        k += 1
        while k < n and text[k] in " \t\r\n":
            k += 1
        if k >= n:
            unterminated = True
            cut = "eq"
            j = k
            break
        q = text[k]
        if q in "\"'":
            close = text.find(q, k + 1)
            if close == -1:
                unterminated = True
                cut = "quote"
                vend = n
                value = text[k + 1:n]
            else:
                vend = close + 1
                value = text[k + 1:close]
            attrs.append({"name": aname, "start": astart, "vend": vend,
                          "value": value, "quoted": True})
            if "<" in value:
                add("XM-024", astart, "literal '<' inside attribute "
                    "value", (astart, vend), True)
            if has_bare_amp(value):
                add("XM-015", astart, "bare '&' inside attribute value",
                    (astart, vend), True)
            j = vend
        else:
            k2 = k
            while k2 < n and text[k2] not in " \t\r\n>":
                if text[k2] == "/" and text[k2 + 1:k2 + 2] == ">":
                    break
                k2 += 1
            vend = k2 if k2 > k else k + 1
            value = text[k:vend]
            attrs.append({"name": aname, "start": astart, "vend": vend,
                          "value": value, "quoted": False})
            add("XM-020", astart, "attribute value is not quoted",
                (astart, vend), True)
            if "<" in value:
                add("XM-024", astart, "literal '<' inside unquoted "
                    "attribute value", (astart, vend), True)
            if has_bare_amp(value):
                add("XM-015", astart, "bare '&' inside unquoted "
                    "attribute value", (astart, vend), True)
            j = vend
        nxt = text[j:j + 1] if j < n else ""
        if nxt and nxt not in " \t\r\n/>":
            add("XM-023", j, "attributes jammed together without "
                "whitespace", (astart, min(n, j + 8)), True)
    if unterminated:
        add("XM-006", i, "start-tag of <" + name + "> cut off by end "
            "of input", (i, n), True)
        events.append({"kind": "start", "start": i, "end": n, "name":
                       name, "attrs": attrs, "self_closing": False,
                       "closed": False, "cut": cut})
        return n
    events.append({"kind": "start", "start": i, "end": j, "name": name,
                   "attrs": attrs, "self_closing": False, "closed": True})
    return j


# ------------------------------------------------------------ entities
def parse_entities(subset: str):
    """Parse the internal subset; return (internal, external)."""
    internal, external = {}, []
    for m in re.finditer(
            r"<!ENTITY\s+(?:%\s+)?([A-Za-z_][\w.\-]*)\s+"
            r"(?:\"([^\"]*)\"|'([^']*)')", subset):
        name = m.group(1)
        val = m.group(2) if m.group(2) is not None else m.group(3)
        internal[name] = val
    for m in re.finditer(
            r"<!ENTITY\s+(?:%\s+)?([A-Za-z_][\w.\-]*)\s+"
            r"(?:SYSTEM|PUBLIC)\s+[\"'][^\"']*[\"']", subset):
        name = m.group(1)
        if name not in internal:
            external.append(name)
    return internal, external


def expansion_len(name, entities, memo, visiting):
    """Computed (never performed) expansion length of an entity."""
    if name in memo:
        return memo[name]
    if name in visiting:
        return None                     # self-referential cycle
    visiting.add(name)
    value = entities[name]
    total, k = 0, 0
    while k < len(value):
        if value[k] == "&":
            m = ERE_NAME_RE.match(value, k)
            if m and value[m.end():m.end() + 1] == ";":
                sub = expansion_len(m.group(1), entities, memo, visiting)
                if sub is None:
                    return None
                total += sub
                k = m.end() + 1
                continue
        total += 1
        k += 1
    visiting.discard(name)
    memo[name] = total
    return total


def entity_arithmetic(events):
    """Walk entity declarations and body references; compute, never expand."""
    info = EntityInfo()
    internal, external = {}, []
    for ev in events:
        if ev.get("subset"):
            i2, e2 = parse_entities(ev["subset"])
            internal.update(i2)
            for nm in e2:
                if nm not in external:
                    external.append(nm)
    info.declared = len(internal) + len(external)
    info.external = external
    memo, worst = {}, 0
    for ev in events:
        if ev["kind"] == "eref" and ev.get("name") in internal:
            ln = expansion_len(ev["name"], internal, memo, set())
            if ln is None:
                info.cycle = True
                info.bomb = True
                break
            worst = max(worst, ln)
    for nm in internal:
        ln = expansion_len(nm, internal, memo, set())
        if ln is None:
            info.cycle = True
            info.bomb = True
        else:
            worst = max(worst, ln)
    info.computed_expansion = worst
    if worst > EXPANSION_LIMIT:
        info.bomb = True
    return info


# ------------------------------------------------------------ analysis
def analyze(text, events, findings, line_starts):
    """Second pass: structure, namespaces, root rules, repair ops."""
    ops = []
    stack = []            # open element events
    ns_stack = [{}]       # in-scope prefixes
    root_seen = False
    root_closed = False
    elements = 0
    max_depth = 0

    def add(code, offset, message, repairable=True, span=None):
        line, col = _pos(text, line_starts, offset)
        if span is None:
            span = (offset, min(len(text), offset + 24))
        findings.append(Finding(code, CODE_INDEX[code][1], line, col,
                                mask(message), _snippet(text, *span),
                                repairable))

    def declare_ns(attrs):
        scope = {}
        for a in attrs:
            if a["name"] == "xmlns":
                scope[""] = a["value"]
            elif a["name"].startswith("xmlns:"):
                scope[a["name"][6:]] = a["value"]
        return scope

    def check_prefixes(name, attrs, offset):
        if ":" in name:
            p = name.split(":", 1)[0]
            if p != "xml" and not any(p in s for s in ns_stack):
                add("XM-026", offset, "prefix '" + p + "' has no "
                    "xmlns:" + p + " declaration in scope", False)
        for a in attrs:
            if a["name"] == "xmlns" or a["name"].startswith("xmlns:"):
                continue          # namespace declarations are not
                                 # prefixed attributes to resolve
            if ":" in a["name"]:
                p = a["name"].split(":", 1)[0]
                if p != "xml" and not any(p in s for s in ns_stack):
                    add("XM-026", offset, "attribute prefix '" + p +
                        "' undeclared", False)

    declared_names = set()
    for ev in events:
        if ev.get("subset"):
            i2, e2 = parse_entities(ev["subset"])
            declared_names.update(i2.keys())
            declared_names.update(e2)

    for ev in events:
        kind = ev["kind"]
        if kind == "text":
            seg = text[ev["start"]:ev["end"]]
            for off, ch in enumerate(seg):
                if not legal_xml_char(ch):
                    add("XM-018", ev["start"] + off,
                        "character U+%04X is not legal in XML 1.0"
                        % ord(ch), True,
                        (ev["start"] + off, ev["start"] + off + 1))
            if seg.strip():
                if root_closed:
                    add("XM-012", ev["start"], "text after the root "
                        "element", False)
                elif not root_seen:
                    add("XM-012", ev["start"], "text before the root "
                        "element", False)
            continue
        if kind in ("eref", "bad_amp", "stray_lt"):
            if kind == "eref" and ev.get("name"):
                if ev["name"] not in PREDEFINED \
                        and ev["name"] not in declared_names:
                    add("XM-017", ev["start"], "entity '&" + ev["name"] +
                        ";' referenced but never declared", True,
                        (ev["start"], ev["end"]))
            continue
        if kind in ("pi", "comment", "cdata"):
            if looks_injected(ev.get("body", "")):
                add("XM-030", ev["start"], "instruction-shaped text "
                    "inside " + kind + " - flagged as data, never "
                    "followed", False,
                    (ev["start"], min(len(text), ev["start"] + 48)))
            continue
        if kind == "xmldecl":
            if ev["start"] != 0:
                add("XM-025", ev["start"], "XML declaration is not at "
                    "the very start", False)
            continue
        if kind == "doctype":
            add("XM-027", ev["start"], "DOCTYPE present: entity "
                "declaration surface (" +
                str(entity_arithmetic(events).declared) +
                " entities seen)", False)
            continue
        if kind == "start":
            elements += 1
            ns_stack.append(declare_ns(ev["attrs"]))
            check_prefixes(ev["name"], ev["attrs"], ev["start"])
            if root_closed:
                add("XM-011", ev["start"], "second root-level element "
                    "after the first ended", False)
            root_seen = True
            if ev.get("closed") and not ev.get("self_closing"):
                stack.append(ev)
                max_depth = max(max_depth, len(stack))
                if len(stack) > MAX_DEPTH:
                    add("XM-014", ev["start"], "nesting deeper than "
                        "the " + str(MAX_DEPTH) + " budget", False)
            else:
                ns_stack.pop()
            if not stack and (ev.get("self_closing")
                             or ev.get("closed") is False):
                root_closed = True      # a self-closing root (or a
                                         # truncated top-level tag) ends
                                         # the document element
            continue
        if kind == "close":
            nm = ev["name"]
            if nm is None:
                continue
            if ev.get("truncated"):
                ops.append(Op("DROP", ev["start"], ev["end"], "",
                              "XM-008", "drop close-tag fragment cut "
                              "off by end of input"))
                continue
            if not stack:
                add("XM-009", ev["start"], "close tag </" + nm + "> "
                    "with no open element", True,
                    (ev["start"], ev["end"]))
                ops.append(Op("DROP", ev["start"], ev["end"], "",
                              "XM-009", "drop stray close </" + nm + ">"))
                continue
            if stack[-1]["name"] == nm:
                stack.pop()
                ns_stack.pop()
                if not stack:
                    root_closed = True
                continue
            names = [e["name"] for e in stack]
            if nm in names:
                top = len(stack) - 1
                target = top - names[::-1].index(nm)
                add("XM-010", ev["start"], "close </" + nm + "> crosses "
                    "open <" + stack[-1]["name"] + ">; inner elements "
                    "stay open", True, (ev["start"], ev["end"]))
                while len(stack) - 1 > target:
                    inner = stack.pop()
                    ns_stack.pop()
                    ops.append(Op("INSERT", ev["start"], ev["start"],
                                   "</" + inner["name"] + ">", "XM-010",
                                   "fabricated close </" + inner["name"] +
                                   "> (auto-close to reach </" + nm +
                                   ">)"))
                stack.pop()
                ns_stack.pop()
                if not stack:
                    root_closed = True
            else:
                add("XM-008", ev["start"], "close tag </" + nm + "> "
                    "matches no open element (expected </" +
                    stack[-1]["name"] + ">)", True,
                    (ev["start"], ev["end"]))
                ops.append(Op("DROP", ev["start"], ev["end"], "",
                              "XM-008", "drop mismatched close </" + nm +
                              ">; the stack closes at end of input"))
            continue

    # ---- end of input: truncated constructs + open element stack
    truncated = bool(stack)
    for ev in events:
        if ev["kind"] == "start" and ev.get("closed") is False:
            truncated = True
        if ev["kind"] in ("cdata", "comment", "pi", "doctype") \
                and ev.get("closed") is False:
            truncated = True
    if truncated:
        open_at = [ev["start"] for ev in events
                   if ev["kind"] in ("cdata", "comment", "pi", "doctype")
                   and ev.get("closed") is False]
        add("XM-001", len(text), "input ends while at least one "
            "construct is still open (truncated document)", True,
            (min(open_at) if open_at else 0, len(text)))
    for ev in events:
        if ev["kind"] == "start" and ev.get("closed") is False:
            cut = ev.get("cut")
            closer = {"quote": "\"/>", "eq": "\"\"/>",
                      "after_name": "=\"\"/>"}.get(cut, "/>")
            ops.append(Op("INSERT", len(text), len(text), closer,
                          "XM-006", "fabricated completion of the "
                          "cut-off start-tag <" + ev["name"] + "> ("
                          + closer + ")"))
    for ev in events:
        if ev["kind"] == "cdata" and ev.get("closed") is False:
            ops.append(Op("INSERT", len(text), len(text), "]]>",
                          "XM-003", "fabricated CDATA closer ]]>"))
        if ev["kind"] == "comment" and ev.get("closed") is False:
            ops.append(Op("INSERT", len(text), len(text), "-->",
                          "XM-004", "fabricated comment closer -->"))
        if ev["kind"] == "pi" and ev.get("closed") is False:
            ops.append(Op("INSERT", len(text), len(text), "?>",
                          "XM-005", "fabricated PI closer ?>"))
        if ev["kind"] == "doctype" and ev.get("closed") is False:
            closer = "]>" if ev.get("subset_open") else ">"
            ops.append(Op("INSERT", len(text), len(text), closer,
                          "XM-007", "fabricated declaration closer " +
                          closer))
    while stack:
        el = stack.pop()
        add("XM-002", el["start"], "element <" + el["name"] + "> never "
            "closed", True, (el["start"], el["end"]))
        ops.append(Op("INSERT", len(text), len(text),
                      "</" + el["name"] + ">", "XM-002",
                      "fabricated close </" + el["name"] +
                      "> (truncation recovery)"))
    if elements == 0 and not truncated:
        add("XM-013", 0, "no root element in the document", False)

    return ops, elements, max_depth


# ------------------------------------------------------ char-level ops
def char_level_ops(text, events):
    """Repair ops for scanner-level findings (escape stray '&' and '<')."""
    ops = []
    declared_names = set()
    for ev in events:
        if ev.get("subset"):
            i2, e2 = parse_entities(ev["subset"])
            declared_names.update(i2.keys())
            declared_names.update(e2)
    for ev in events:
        if ev["kind"] == "text":
            for off, ch in enumerate(text[ev["start"]:ev["end"]]):
                if not legal_xml_char(ch):
                    ops.append(Op("DROP", ev["start"] + off,
                                  ev["start"] + off + 1, "", "XM-018",
                                  "drop character not legal in XML 1.0"))
        if ev["kind"] == "bad_amp":
            m = NAME_RE.match(text, ev["end"])
            code = "XM-019" if m else "XM-015"
            ops.append(Op("EDIT", ev["start"], ev["end"], "&amp;",
                          code, "escape bare '&' as &amp;"))
        if ev["kind"] == "stray_lt":
            ops.append(Op("EDIT", ev["start"], ev["end"], "&lt;",
                          "XM-016", "escape stray '<' as &lt;"))
        if ev["kind"] == "eref" and ev.get("name") \
                and ev["name"] not in PREDEFINED \
                and ev["name"] not in declared_names:
            ops.append(Op("EDIT", ev["start"], ev["end"],
                          "&amp;" + text[ev["start"] + 1:ev["end"]],
                          "XM-017", "escape undeclared entity reference"))
        if ev["kind"] == "eref" and ev.get("charref"):
            ref = text[ev["start"]:ev["end"]]
            cp = charref_cp(ref) if CHAR_REF_RE.match(ref) else None
            if cp is None or not legal_xml_char(chr(cp)):
                ops.append(Op("EDIT", ev["start"], ev["end"],
                              "&amp;" + ref[1:], "XM-018",
                              "escape invalid character reference"))
    return ops


def attr_level_ops(text, events):
    """Quote unquoted values, escape traps, drop duplicate attributes."""
    ops = []
    for ev in events:
        if ev["kind"] != "start":
            continue
        seen = {}
        for a in ev["attrs"]:
            seen[a["name"]] = seen.get(a["name"], 0) + 1
            if seen[a["name"]] == 2:
                ops.append(Op("DROP", a["start"], a["vend"], "",
                              "XM-021", "drop duplicate attribute '" +
                              a["name"] + "' (first value wins)"))
            nxt = text[a["vend"]:a["vend"] + 1] \
                if a["vend"] < len(text) else ""
            if nxt and nxt not in " \t\r\n/>":
                ops.append(Op("INSERT", a["vend"], a["vend"], " ",
                              "XM-023", "insert missing attribute "
                              "separator"))
            if not a["quoted"]:
                v = escape_bare_amp(a["value"]) \
                    .replace("<", "&lt;").replace('"', "&quot;")
                ops.append(Op("EDIT", a["start"], a["vend"],
                              a["name"] + "=\"" + v + "\"", "XM-020",
                              "quote the unquoted attribute value"))
            else:
                if "<" in a["value"] or has_bare_amp(a["value"]):
                    v = escape_bare_amp(a["value"]).replace("<", "&lt;")
                    code = "XM-024" if "<" in a["value"] else "XM-015"
                    ops.append(Op("EDIT", a["start"], a["vend"],
                                  a["name"] + "=\"" + v + "\"", code,
                                  "escape the trap inside the "
                                  "attribute value"))
    return ops


# ------------------------------------------------------------- audit
def audit_text(body: str) -> AuditResult:
    """Full audit of an XML text; returns findings, verdict, metrics."""
    res = AuditResult(chars=len(body))
    if not isinstance(body, str):
        raise TypeError("audit_text expects str")
    if "\x00" in body:
        res.verdict = "REFUSE"
        res.findings = [Finding("XM-018", "REFUSE", 1, 1,
                                "NUL byte in input - fail closed",
                                "<NUL>", False)]
        return res
    if len(body) > MAX_CHARS:
        res.verdict = "REFUSE"
        res.findings = [Finding("XM-014", "REFUSE", 1, 1,
                                "input exceeds the 2 MiB budget - fail "
                                "closed", "<" + str(len(body)) + " chars>",
                                False)]
        return res
    lines = body.count("\n") + 1
    res.lines = lines
    if lines > MAX_LINES or max((len(x) for x in body.split("\n")),
                                default=0) > MAX_LINE:
        res.verdict = "REFUSE"
        res.findings = [Finding("XM-014", "REFUSE", 1, 1,
                                "line-count or line-length budget "
                                "exceeded - fail closed", "<budget>",
                                False)]
        return res
    text = body
    if text.startswith(BOM):
        res.bom = True
        text = text[1:]

    events, findings, line_starts = tokenize(text)
    ops, elements, max_depth = analyze(text, events, findings, line_starts)
    ent = entity_arithmetic(events)
    res.entities = ent
    res.elements = elements
    res.max_depth = max_depth
    if ent.bomb:
        findings.append(Finding(
            "XM-028", "REFUSE", 1, 1,
            "entity expansion computed at " +
            _human(ent.computed_expansion) +
            (" (self-referential cycle)" if ent.cycle else "") +
            " - exceeds the 1 MiB budget; never expanded",
            "<" + str(ent.declared) + " entities>", False))
    for name in ent.external:
        line, col = 1, 1
        for ev in events:
            if ev["kind"] == "doctype":
                line, col = _pos(text, line_starts, ev["start"])
        findings.append(Finding(
            "XM-029", "HIGH", line, col,
            "external entity '" + name + "' declared (SYSTEM/PUBLIC) "
            "- XXE surface, never resolved",
            "<!ENTITY " + name + " SYSTEM ...>", False))
    findings.sort(key=lambda f: (f.line, f.col, f.code))
    res.findings = findings
    if any(f.severity == "REFUSE" for f in findings):
        res.verdict = "REFUSE"
    elif any(f.severity in ("HIGH", "MED") for f in findings):
        res.verdict = "BROKEN"
    else:
        res.verdict = "CLEAN"
    return res


def _human(n: int) -> str:
    if n >= 1024 * 1024:
        return "%.1f MiB" % (n / 1024 / 1024)
    if n >= 1024:
        return "%.1f KiB" % (n / 1024)
    return str(n)


# ------------------------------------------------------------- repair
def plan_ops(text: str) -> list:
    """All repair ops for this text, sorted and non-overlapping."""
    body = text[1:] if text.startswith(BOM) else text
    events, findings, line_starts = tokenize(body)
    ops, _el, _md = analyze(body, events, findings, line_starts)
    ops += char_level_ops(body, events)
    ops += attr_level_ops(body, events)
    ops.sort(key=lambda o: (o.offset, o.end))
    for a, b in zip(ops, ops[1:]):
        if a.end > b.offset:
            raise RuntimeError("overlapping repair ops")
    return ops


def apply_ops(text: str, ops: list) -> str:
    """Assemble the mended copy; every op cites its finding code."""
    body = text[1:] if text.startswith(BOM) else text
    out, cursor = [], 0
    for op in ops:
        out.append(body[cursor:op.offset])
        if op.kind != "DROP":
            out.append(op.new)
        cursor = op.end if op.end > op.offset else op.offset
    out.append(body[cursor:])
    mended = "".join(out)
    if text.startswith(BOM):
        return BOM + mended
    return mended


def fidelity(text: str, ops: list, out_text: str) -> dict:
    """Account for every character of the original."""
    orig = len(text)
    dropped = sum(o.end - o.offset for o in ops if o.kind == "DROP")
    edited = sum(o.end - o.offset for o in ops if o.kind == "EDIT")
    inserted = sum(len(o.new) for o in ops if o.kind == "INSERT") \
        + sum(len(o.new) - (o.end - o.offset) for o in ops
              if o.kind == "EDIT")
    produced = sum(len(o.new) for o in ops if o.kind == "EDIT")
    kept = orig - dropped - edited
    return {
        "orig": orig, "kept": kept, "repaired": edited,
        "dropped": dropped, "fabricated": inserted,
        "out_len": len(out_text), "produced": produced,
    }


# ------------------------------------------------------------ reports
def _pct(part, whole):
    return ("%.1f%%" % (100.0 * part / whole)) if whole else "0.0%"


def render_report(result: AuditResult, name: str) -> str:
    lines = []
    lines.append("# tagmend audit - " + name)
    lines.append("")
    sev = {s: sum(1 for f in result.findings if f.severity == s)
           for s in ("REFUSE", "HIGH", "MED", "INFO")}
    if result.findings:
        lines.append("- verdict: **" + result.verdict + "** (" +
                     str(len(result.findings)) + " findings: " +
                     ", ".join(str(sev[s]) + " " + s.lower()
                               for s in ("REFUSE", "HIGH", "MED", "INFO")
                               if sev[s]) + ")")
    else:
        lines.append("- verdict: **" + result.verdict + "** (0 findings)")
    lines.append("- input: " + str(result.chars) + " chars, " +
                 str(result.lines) + " lines, " + str(result.elements) +
                 " elements, max depth " + str(result.max_depth) +
                 (", UTF-8 BOM preserved" if result.bom else ""))
    lines.append("- entity arithmetic: " + str(result.entities.declared) +
                 " declared, computed expansion " +
                 _human(result.entities.computed_expansion) +
                 " - 0 bytes ever expanded")
    lines.append("- repairable findings: " +
                 str(sum(1 for f in result.findings if f.repairable)))
    lines.append("- exit code: " + str(exit_for(result)))
    lines.append("")
    if result.findings:
        lines.append("| code | pos | sev | evidence | note |")
        lines.append("|---|---|---|---|---|")
        for f in result.findings:
            lines.append("| " + f.code + " | " + str(f.line) + ":" +
                         str(f.col) + " | " + f.severity.lower() + " | `" +
                         f.evidence + "` | " + f.message + " |")
        lines.append("")
    lines.append("<!-- deterministic: same input, byte-identical report; "
                 "credentials masked; entities never expanded -->")
    return "\n".join(lines) + "\n"


def render_json(result: AuditResult, name: str, source: str) -> str:
    payload = {
        "tool": "tagmend", "version": VERSION, "input": name,
        "verdict": result.verdict,
        "exit_code": exit_for(result),
        "metrics": {
            "chars": result.chars, "lines": result.lines,
            "elements": result.elements, "max_depth": result.max_depth,
            "sha256": hashlib.sha256(
                source.encode("utf-8")).hexdigest()[:16],
        },
        "entities": {
            "declared": result.entities.declared,
            "external": result.entities.external,
            "computed_expansion": result.entities.computed_expansion,
            "bomb": result.entities.bomb, "expanded": 0,
        },
        "findings": [{
            "code": f.code, "severity": f.severity,
            "line": f.line, "col": f.col,
            "message": f.message, "evidence": f.evidence,
            "repairable": f.repairable,
        } for f in result.findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def exit_for(result: AuditResult) -> int:
    if result.verdict == "REFUSE":
        return EXIT_REFUSE
    if result.verdict == "CLEAN":
        return EXIT_CLEAN
    return EXIT_FINDINGS


def render_receipt(before: AuditResult, after: AuditResult, ops: list,
                   fid: dict, out_name: str, in_name: str) -> str:
    lines = []
    lines.append("# tagmend repair receipt - " + in_name +
                 " -> " + out_name)
    lines.append("")
    lines.append("- consent: --yes given; the original is never written")
    lines.append("- before: " + before.verdict + " (" +
                 str(len(before.findings)) + " findings) -> after: " +
                 after.verdict + " (" + str(len(after.findings)) +
                 " findings)")
    n_ins = sum(1 for o in ops if o.kind == "INSERT")
    n_edt = sum(1 for o in ops if o.kind == "EDIT")
    n_dr = sum(1 for o in ops if o.kind == "DROP")
    lines.append("- ops applied: " + str(len(ops)) +
                 " (" + str(n_ins) + " inserts, " + str(n_edt) +
                 " edits, " + str(n_dr) + " drops)")
    lines.append("")
    lines.append("## ops")
    lines.append("")
    lines.append("| # | op | at | chars | code | label |")
    lines.append("|---|---|---|---|---|---|")
    for k, o in enumerate(ops, 1):
        lines.append("| " + str(k) + " | " + o.kind.lower() + " | " +
                     str(o.offset) + " | " +
                     (str(o.end - o.offset) if o.kind != "INSERT"
                      else "+" + str(len(o.new))) + " | " + o.code +
                     " | " + mask(o.label) + " |")
    lines.append("")
    lines.append("## fidelity")
    lines.append("")
    lines.append("- kept verbatim: " + str(fid["kept"]) + " / " +
                 str(fid["orig"]) + " chars (" +
                 _pct(fid["kept"], fid["orig"]) + ")")
    lines.append("- repaired spans: " + str(fid["repaired"]) +
                 " chars rewritten -> " + str(fid["produced"]) +
                 " chars produced")
    lines.append("- dropped: " + str(fid["dropped"]) + " chars (" +
                 _pct(fid["dropped"], fid["orig"]) + ") - every drop "
                 "cited above")
    lines.append("- fabricated (inserted): " + str(fid["fabricated"]) +
                 " chars - NOT present in the original")
    lines.append("- identity: " + str(fid["orig"]) + " original = " +
                 str(fid["kept"]) + " kept + " + str(fid["repaired"]) +
                 " repaired + " + str(fid["dropped"]) + " dropped; " +
                 "output " + str(fid["out_len"]) + " chars")
    lines.append("")
    residual = after.findings
    if residual:
        lines.append("## residual findings (need a human)")
        lines.append("")
        for f in residual:
            lines.append("- " + f.code + " " + str(f.line) + ":" +
                         str(f.col) + " - " + f.message)
    else:
        lines.append("## residual findings")
        lines.append("")
        lines.append("- none - re-audit of the mended copy is CLEAN")
    lines.append("")
    lines.append("<!-- deterministic receipt; nothing was expanded, "
                 "resolved or fetched -->")
    return "\n".join(lines) + "\n"


def render_plan(text: str, ops: list) -> str:
    lines = ["# tagmend repair plan (consent NOT given)", ""]
    lines.append("| # | op | at | code | label |")
    lines.append("|---|---|---|---|---|")
    for k, o in enumerate(ops, 1):
        lines.append("| " + str(k) + " | " + o.kind.lower() + " | " +
                      str(o.offset) + " | " + o.code + " | " +
                      mask(o.label) + " |")
    lines.append("")
    lines.append("<!-- nothing written without --yes; the original is "
                 "never a write target -->")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- CLI
def _atomic_write(path: str, data: str) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".tagmend-", dir=directory,
                               text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_text(path: str) -> str:
    try:
        raw = open(path, "rb").read()
    except OSError as exc:
        sys.stderr.write("tagmend: cannot read %s: %s\n" % (path, exc))
        raise SystemExit(EXIT_REFUSE)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        sys.stderr.write("tagmend: input is not valid UTF-8 - "
                         "REFUSE (fail closed): %s\n" % exc)
        raise SystemExit(EXIT_REFUSE)


def cmd_audit(args) -> int:
    text = load_text(args.file)
    result = audit_text(text)
    name = os.path.basename(args.file)
    sys.stdout.write(render_report(result, name))
    if args.o:
        _atomic_write(args.o, render_report(result, name))
    if args.report_json:
        _atomic_write(args.report_json, render_json(result, name, text))
    return exit_for(result)


def cmd_repair(args) -> int:
    text = load_text(args.file)
    result = audit_text(text)
    if result.verdict == "REFUSE":
        sys.stderr.write("tagmend: REFUSE - fail closed, nothing "
                         "written\n")
        return EXIT_REFUSE
    ops = plan_ops(text)
    if not ops:
        sys.stderr.write("tagmend: no automatically-repairable findings "
                          "- nothing written\n")
        return EXIT_NOT_REPAIRABLE
    if not args.yes:
        sys.stdout.write(render_plan(text, ops))
        sys.stderr.write("tagmend: consent required - rerun with --yes "
                         "to write the mended copy\n")
        return EXIT_CONSENT
    out_path = args.o or (args.file + ".mended.xml")
    if os.path.abspath(out_path) == os.path.abspath(args.file):
        sys.stderr.write("tagmend: refusing to overwrite the original "
                         "file\n")
        return EXIT_REFUSE
    if os.path.exists(out_path):
        sys.stderr.write("tagmend: refusing to overwrite existing "
                         "output " + out_path + "\n")
        return EXIT_REFUSE
    out_text = apply_ops(text, ops)
    after = audit_text(out_text)
    _atomic_write(out_path, out_text)
    fid = fidelity(text, ops, out_text)
    receipt = render_receipt(result, after, ops, fid,
                             os.path.basename(out_path),
                             os.path.basename(args.file))
    sys.stdout.write(receipt)
    return exit_for(after)


def cmd_codes(_args) -> int:
    for code, slug, sev, desc in TAXONOMY:
        sys.stdout.write("%s %-26s %-6s %s\n" % (code, slug, sev.lower(),
                                                 desc))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="tagmend",
        description="Repair broken XML with evidence, consent, and a "
                    "fidelity receipt.")
    ap.add_argument("--version", action="version",
                    version="tagmend " + VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_audit = sub.add_parser("audit", help="audit an XML file")
    p_audit.add_argument("file")
    p_audit.add_argument("-o", "--output-report", dest="o")
    p_audit.add_argument("--report-json")
    p_audit.set_defaults(func=cmd_audit)
    p_repair = sub.add_parser("repair", help="plan or apply repairs")
    p_repair.add_argument("file")
    p_repair.add_argument("--yes", action="store_true",
                          help="explicit consent to write the mended "
                               "copy")
    p_repair.add_argument("-o", "--output", dest="o")
    p_repair.set_defaults(func=cmd_repair)
    p_codes = sub.add_parser("codes", help="print the taxonomy")
    p_codes.set_defaults(func=cmd_codes)
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
