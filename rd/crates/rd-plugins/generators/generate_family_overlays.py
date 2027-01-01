#!/usr/bin/env python3
"""Generate `rd/crates/rd-plugins/src/family_overlays.rs` from legacy JDownloader sources.

Reads the read-only legacy Java tree (default /root/RDownloader/JDownloader/src) and
emits deterministic, tracked Rust config data for the Slice C Tier 1 family overlays:

  * 25 `PornEmbedParser` subclasses
  * 12 `MightyScriptAdLinkFly` subclasses
  * 7  `AbstractPastebinCrawler` subclasses

Subclasses whose legacy flow needs hand-ported hooks are still emitted as configs plus a
hook name; the hook implementations live in `src/family_hooks.rs`.

Run from the rd workspace root:

    python3 crates/rd-plugins/generators/generate_family_overlays.py \
        --legacy /root/RDownloader/JDownloader/src \
        --out crates/rd-plugins/src/family_overlays.rs

The script rewrites legacy URL lookarounds into Rust-regex-safe patterns:

  * negative prefix lookaheads (`(?!full)`, `(?!tags?|categories)`, XxxBunker's
    excluded path prefixes) become an exact prefix-complement character-class expression;
  * when the complement exceeds the 4 KiB manifest pattern budget (XxxBunker), the pattern is
    split into disjoint per-initial-character patterns (12 total for XxxBunker) whose union is
    the exact same language;
  * no lookaround, backreference, or JS-regex feature survives; no pattern exceptions remain
    for the emitted families.
"""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

sys.setrecursionlimit(10000)

# Classes whose legacy flow is not honestly expressible with the family config + hooks.
SKIP_PORN_EMBED = {
    "UboachanNet": (
        "extends AbstractChan (not one of the Slice C family engines); no AbstractChan engine "
        "in rd-plugins yet"
    ),
    "EroVideoNet": (
        "custom decryptIt downloads evplayer.swf and derives an MD5 delimiter plus an HLS "
        "quality selection; no SWF decompressor in rd-plugins"
    ),
    "SexComCrawler": (
        "custom decryptIt implements user-profile pagination, shorts.sex.com JSON API, "
        "pin/gif extraction and direct-http headers beyond PornEmbedOverrides"
    ),
}

PORN_EMBED_HOOKS = {
    "BadJoJoComDecrypter": "embed_urls,is_offline",
    "BoysfoodComCrawler": "embed_urls,file_title",
    "CaminspectorNet": "post_process",
    "CamwhoresTvCrawler": "is_selfhosted,file_title",
    "DefinebabeComDecrypter": "file_title",
    "FapboxComCrawler": "file_title",
    "FullpornerCom": "post_process",
    "HqpornerCom": "post_process,extra_links",
    "PornadoCo": "pre_process,file_title",
    "StileProjectComDecrypter": "file_title",
}

ADLINK_HOOKS = {
    "AdshortCo": "pre_crawl,prepare_profile",
    "ClicksflyCom": "pre_crawl",
    "ShrinkeMe": "content_url,handle_landing_redirect",
    "ShrtflyVip": "pre_crawl",
    "UiiIo": "pre_crawl",
}

PASTEBIN_HOOKS = {
    "JustPasteIt": "crawl_metadata",
    "Paste2OrgCrawler": "crawl_metadata",
    "PastebinComCrawler": "crawl_metadata",
    "PastehillCom": "crawl_metadata",
}

MODIFIER_RE = r"(?:(?:public|protected|private|static|final)\s+)*"


def strip_comments(text):
    """Remove Java comments while preserving string and char literals."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
        elif text.startswith("//", i):
            j = text.find("\n", i)
            if j == -1:
                break
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j == -1:
                break
            out.append("\n" * text.count("\n", i, j))
            i = j + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def unescape_java(literal):
    """Decode a Java string literal body (without the surrounding quotes)."""
    out = []
    i = 0
    while i < len(literal):
        ch = literal[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(literal):
            break
        esc = literal[i]
        mapping = {
            "n": "\n",
            "r": "\r",
            "t": "\t",
            "b": "\b",
            "f": "\f",
            "\\": "\\",
            '"': '"',
            "'": "'",
        }
        if esc in mapping:
            out.append(mapping[esc])
            i += 1
        elif esc == "u":
            hex_digits = literal[i + 1 : i + 5]
            out.append(chr(int(hex_digits, 16)))
            i += 5
        elif esc in "01234567":
            digits = esc
            i += 1
            while i < len(literal) and len(digits) < 3 and literal[i] in "01234567":
                digits += literal[i]
                i += 1
            out.append(chr(int(digits, 8)))
        else:
            out.append(esc)
            i += 1
    return "".join(out)


STRING_LIT_RE = re.compile(r'"((?:\\.|[^"\\])*)"')


def string_literals(fragment):
    return [unescape_java(m.group(1)) for m in STRING_LIT_RE.finditer(fragment)]


def find_matching_brace(text, open_index):
    depth = 0
    i = open_index
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    break
                i += 1
        elif c == "'":
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "'":
                    break
                i += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced braces")


def find_method(source, name):
    """Return the body (inside braces) of the first method declaration named `name`."""
    pattern = re.compile(
        r"(?m)^[ \t]*"
        + MODIFIER_RE
        + r"[A-Za-z0-9_<>\[\], ?.]+\s+"
        + re.escape(name)
        + r"\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{"
    )
    match = pattern.search(source)
    if not match:
        return None
    open_index = source.index("{", match.end() - 1)
    close_index = find_matching_brace(source, open_index)
    return source[open_index + 1 : close_index]


def find_string_array_field(source, field):
    pattern = re.compile(
        r"(?:String\s*\[\]\s*" + re.escape(field) + r"|String\s+" + re.escape(field) + r"\s*\[\])\s*=\s*(?:new\s+String\s*\[\]\s*)?\{"
    )
    match = pattern.search(source)
    if not match:
        return None
    open_index = source.index("{", match.end() - 1)
    close_index = find_matching_brace(source, open_index)
    return string_literals(source[open_index + 1 : close_index])


def regex_escape_domain(domain):
    return domain.replace(".", r"\.").replace("-", r"\-")


def rust_str(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def rust_opt_str(value):
    return "None" if value is None else f"Some({rust_str(value)})"


def rust_opt_string(value):
    return "None" if value is None else f"Some({rust_str(value)}.to_string())"


def rust_str_vec(values):
    if not values:
        return "Vec::new()"
    return "vec![" + ", ".join(f"{rust_str(v)}.to_string()" for v in values) + "]"


def rust_replacements(values):
    if not values:
        return "Vec::new()"
    inner = ", ".join(
        f"({rust_str(a)}.to_string(), {rust_str(b)}.to_string())" for a, b in values
    )
    return "vec![" + inner + "]"


class Legacy:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.decrypters = self.root / "jd" / "plugins" / "decrypter"
        self.hosters = self.root / "jd" / "plugins" / "hoster"
        self.cache = {}

    def source(self, class_name, prefer_hoster=False):
        folders = (self.hosters, self.decrypters) if prefer_hoster else (self.decrypters, self.hosters)
        for folder in folders:
            key = (folder.name, class_name)
            if key not in self.cache:
                path = folder / f"{class_name}.java"
                if path.exists():
                    raw = path.read_text(encoding="utf-8")
                    self.cache[key] = (strip_comments(raw), str(path))
                else:
                    self.cache[key] = (None, None)
            if self.cache[key][0] is not None:
                return self.cache[key]
        return (None, None)

    def decrypter_source(self, class_name):
        source, _ = self.source(class_name)
        return source


def discover_subclasses(legacy, base):
    names = []
    for path in sorted(legacy.decrypters.glob("*.java")):
        raw = path.read_text(encoding="utf-8")
        if re.search(r"\bclass\s+\w+\s+extends\s+" + re.escape(base) + r"\b", raw):
            names.append(path.stem)
    return sorted(names)


def extract_annotation(source):
    match = re.search(r"@DecrypterPlugin\s*\(", source)
    if not match:
        return [], []
    open_index = source.index("(", match.end() - 1)
    depth = 0
    i = open_index
    while i < len(source):
        c = source[i]
        if c == '"':
            i += 1
            while i < len(source):
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == '"':
                    break
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                break
        i += 1
    block = source[open_index + 1 : i]
    names = []
    urls = []
    m = re.search(r"names\s*=\s*\{([^}]*)\}", block)
    if m:
        names = string_literals(m.group(1))
    m = re.search(r"urls\s*=\s*\{([^}]*)\}", block)
    if m:
        urls = string_literals(m.group(1))
    return names, urls


def extract_groups(legacy, class_name, source, annotation_names):
    groups = []
    body = find_method(source, "getPluginDomains")
    if body:
        for m in re.finditer(r"new String\[\]\s*\{([^}]*)\}", body):
            groups.append(string_literals(m.group(1)))
        if not groups:
            for m in re.finditer(r"ret\.add\(\s*([A-Za-z0-9_.]+)\s*\)", body):
                ref = m.group(1)
                if "." in ref:
                    cls, field = ref.rsplit(".", 1)
                else:
                    cls, field = class_name, ref
                target, _ = legacy.source(cls, prefer_hoster=True)
                if target is None:
                    raise ValueError(f"{class_name}: unresolved domain reference {ref}")
                values = find_string_array_field(target, field)
                if values is None:
                    raise ValueError(f"{class_name}: unresolved array {ref}")
                groups.append(values)
    if not groups:
        # MightyScriptAdLinkFlyDefault: getAnnotationNames literal + `domains` static field.
        values = find_string_array_field(source, "domains")
        if values:
            groups.append(values)
    if not groups and annotation_names:
        groups = [[name] for name in annotation_names]
    if not groups:
        raise ValueError(f"{class_name}: no domains found")
    return groups


def expand_lookahead_word(word):
    if word.endswith("?"):
        return [word[:-1], word]
    return [word]


def expand_charclass(body):
    chars = []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            chars.append(body[i + 1])
            i += 2
            continue
        if i + 2 < len(body) and body[i + 1] == "-":
            start, end = body[i], body[i + 2]
            for code in range(ord(start), ord(end) + 1):
                chars.append(chr(code))
            i += 3
            continue
        chars.append(c)
        i += 1
    return sorted(set(chars), key=ord)


def render_class(chars):
    chars = sorted(set(chars), key=ord)
    if not chars:
        return ""
    runs = []
    start = prev = chars[0]
    for c in chars[1:]:
        if ord(c) == ord(prev) + 1:
            prev = c
            continue
        runs.append((start, prev))
        start = prev = c
    runs.append((start, prev))
    parts = []
    for start, end in runs:
        if start == end:
            parts.append(escape_class_char(start))
        elif ord(end) == ord(start) + 1:
            parts.append(escape_class_char(start) + escape_class_char(end))
        else:
            parts.append(escape_class_char(start) + "-" + escape_class_char(end))
    return "[" + "".join(parts) + "]"


def escape_class_char(c):
    if c in "\\]^-[":
        return "\\" + c
    return c


def escape_literal(c):
    if c.isalnum() or c == "_":
        return c
    return "\\" + c


def complement_prefix_regex(chars, min_len, words):
    char_set = set(chars)
    words = [w for w in words if set(w) <= char_set]
    words = sorted(set(words), key=lambda w: (len(w), w))
    minimal = []
    for w in words:
        if not any(w.startswith(p) for p in minimal):
            minimal.append(w)
    words = set(minimal)
    class_lit = render_class(chars)

    def gen(prefix):
        branches = []
        if len(prefix) >= min_len:
            branches.append("")
        allowed = []
        for c in chars:
            q = prefix + c
            if q in words:
                continue
            if any(w.startswith(q) for w in words):
                sub = gen(q)
                branches.append(escape_literal(c) + sub)
            else:
                allowed.append(c)
        if allowed:
            total = len(prefix) + 1
            if total >= min_len:
                suffix = class_lit + "*"
            else:
                rem = min_len - total
                suffix = class_lit + "{" + str(rem) + ",}"
            branches.append(render_class(allowed) + suffix)
        return group_alternation(branches)

    result = gen("")
    return result


def group_alternation(branches):
    branches = [b for b in branches if b is not None]
    if not branches:
        return "(?!)"
    if len(branches) == 1:
        return branches[0]
    return "(?:" + "|".join(branches) + ")"


def split_complement_prefix_regex(chars, min_len, words):
    char_set = set(chars)
    words = [w for w in words if set(w) <= char_set]
    words = sorted(set(words), key=lambda w: (len(w), w))
    minimal = []
    for w in words:
        if not any(w.startswith(p) for p in minimal):
            minimal.append(w)
    words = minimal
    class_lit = render_class(chars)
    first_chars = {w[0] for w in words}
    allowed_first = [c for c in chars if c not in first_chars]
    parts = []

    def repeat_suffix(remaining):
        if remaining <= 0:
            return class_lit + "*"
        return class_lit + "{" + str(remaining) + ",}"

    if allowed_first:
        parts.append(render_class(allowed_first) + repeat_suffix(min_len - 1))
    for first in sorted(first_chars, key=ord):
        if any(w == first for w in words):
            continue
        tails = [w[1:] for w in words if w.startswith(first) and len(w) > 1]
        remaining = max(0, min_len - 1)
        if tails:
            sub = complement_prefix_regex(chars, remaining, tails)
        else:
            sub = repeat_suffix(remaining)
        parts.append(escape_literal(first) + sub)
    return parts


def rewrite_lookarounds_list(pattern, class_name, max_len=3800):
    def parse_at(index):
        words = []
        j = index
        while pattern.startswith("(?!", j):
            k = pattern.find(")", j + 3)
            if k == -1:
                raise ValueError(f"{class_name}: unbalanced lookahead in {pattern}")
            for word in pattern[j + 3 : k].split("|"):
                words.extend(expand_lookahead_word(word))
            j = k + 1
        capture = pattern.startswith("(", j) and not pattern.startswith("(?", j)
        if capture:
            token_re = re.match(r"\(\[([^\]]+)\](?:\{(\d+),\}|(\+|\*|\?))?\)", pattern[j:])
        else:
            token_re = re.match(r"\[([^\]]+)\](?:\{(\d+),\}|(\+|\*|\?))?", pattern[j:])
        if not token_re:
            raise ValueError(
                f"{class_name}: unsupported lookahead continuation at {pattern[j:j+40]!r}"
            )
        token = token_re.group(0)
        chars = expand_charclass(token_re.group(1))
        if token_re.group(2) is not None:
            min_len = int(token_re.group(2))
        elif token_re.group(3) in ("+", None):
            min_len = 1
        elif token_re.group(3) == "*":
            min_len = 0
        else:
            min_len = 1
        complement = complement_prefix_regex(chars, min_len, words)
        if len(complement) > max_len:
            options = split_complement_prefix_regex(chars, min_len, words)
        else:
            options = [complement]
        wrapped = []
        for option in options:
            wrapped.append(("(" + option + ")") if capture else ("(?:" + option + ")"))
        return j + len(token), wrapped

    def walk(index, prefix):
        if index >= len(pattern):
            return [prefix]
        if pattern.startswith("(?!", index):
            next_index, options = parse_at(index)
            results = []
            for option in options:
                results.extend(walk(next_index, prefix + option))
            return results
        return walk(index + 1, prefix + pattern[index])

    results = walk(0, "")
    for result in results:
        if re.search(r"\(\?[=!<]", result):
            raise ValueError(f"{class_name}: lookaround survived rewrite: {result}")
    return results


def rewrite_lookarounds(pattern, class_name):
    results = rewrite_lookarounds_list(pattern, class_name)
    if len(results) != 1:
        raise ValueError(f"{class_name}: pattern unexpectedly split: {pattern}")
    return results[0]


def rewrite_patterns(patterns, class_name):
    out = []
    for pattern in patterns:
        out.extend(rewrite_lookarounds_list(pattern, class_name))
    return out


def find_top_level_plus_terms(expr):
    terms = []
    depth = 0
    start = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if c == '"':
            i += 1
            while i < len(expr):
                if expr[i] == "\\":
                    i += 2
                    continue
                if expr[i] == '"':
                    break
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "+" and depth == 0:
            terms.append(expr[start:i].strip())
            start = i + 1
        i += 1
    terms.append(expr[start:].strip())
    return [t for t in terms if t]


def parse_call_arg(expr, function_name):
    """Return argument string for `function_name(arg)` if expr is exactly such a call."""
    prefix = function_name + "("
    idx = expr.find(prefix)
    if idx == -1:
        return None
    i = idx + len(prefix)
    depth = 1
    start = i
    while i < len(expr):
        c = expr[i]
        if c == '"':
            i += 1
            while i < len(expr):
                if expr[i] == "\\":
                    i += 2
                    continue
                if expr[i] == '"':
                    break
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return expr[start:i]
        i += 1
    return None


def extract_class_constants(source):
    constants = {}
    for m in re.finditer(
        r"(?m)^\s*(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:final\s+)?String\s+(\w+)\s*=\s*\"((?:\\.|[^\"\\])*)\"\s*;",
        source,
    ):
        constants[m.group(1)] = unescape_java(m.group(2))
    return constants


def host_pattern(groups):
    return "(?:" + "|".join(regex_escape_domain(d) for d in groups) + ")"


def eval_expr(expr, env, groups, current_group, host, source, legacy, class_name):
    terms = find_top_level_plus_terms(expr)
    out = []
    for term in terms:
        value = eval_term(term, env, groups, current_group, host, source, legacy, class_name)
        out.append(value)
    return "".join(out)


def eval_term(term, env, groups, current_group, host, source, legacy, class_name):
    term = term.strip()
    if term.startswith('"') and term.endswith('"'):
        return unescape_java(term[1:-1])
    if term in env:
        return env[term]
    arg = parse_call_arg(term, "buildHostsPatternPart")
    if arg is not None and term.startswith("buildHostsPatternPart"):
        arg = arg.strip()
        if ".get(0)" in arg:
            return host_pattern(groups[0])
        if arg in ("domains", "pluginDomains"):
            if current_group is None:
                raise ValueError(f"{class_name}: buildHostsPatternPart without group")
            return host_pattern(current_group)
        raise ValueError(f"{class_name}: unsupported buildHostsPatternPart arg {arg}")
    arg = parse_call_arg(term, "Pattern.quote")
    if arg is not None:
        inner = eval_expr(arg, env, groups, current_group, host, source, legacy, class_name)
        return regex_escape_domain(inner)
    arg = parse_call_arg(term, "Regex.escape")
    if arg is not None:
        inner = eval_expr(arg, env, groups, current_group, host, source, legacy, class_name)
        return regex_escape_domain(inner)
    if term in ("this.getHost()", "getHost()"):
        return host
    if term == "getHostsPattern()":
        return hosts_pattern_for(legacy, class_name, source)
    if "." in term:
        cls, field = term.rsplit(".", 1)
        if cls in ("this", "Pattern", "Regex"):
            raise ValueError(f"{class_name}: unsupported term {term}")
        target, _ = legacy.source(cls, prefer_hoster=True)
        if target is not None:
            constants = extract_class_constants(target)
            if field in constants:
                return constants[field]
        constants = extract_class_constants(source)
        if field in constants:
            return constants[field]
        raise ValueError(f"{class_name}: unresolved term {term}")
    constants = extract_class_constants(source)
    if term in constants:
        return constants[term]
    raise ValueError(f"{class_name}: unresolved term {term!r} in {source[:120]!r}")


def hosts_pattern_for(legacy, class_name, source):
    domains = find_string_array_field(source, "domains")
    if domains is None:
        body = find_method(source, "getHostsPattern")
        if body:
            for m in re.finditer(r"Pattern\.quote\((\w+)\)", body):
                var = m.group(1)
                domains = find_string_array_field(source, var)
                if domains:
                    break
    if not domains:
        raise ValueError(f"{class_name}: cannot resolve getHostsPattern domains")
    return "https?://(?:www\\.)?(?:" + "|".join(regex_escape_domain(d) for d in domains) + ")"


def split_top_level_commas(text):
    parts = []
    depth = 0
    start = 0
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    break
                i += 1
        elif c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def collect_add_expressions(body):
    exprs = []
    idx = 0
    while True:
        found = body.find("ret.add(", idx)
        if found == -1:
            break
        arg = parse_call_arg(body[found:], "ret.add")
        if arg is not None and "new ArrayList" not in arg:
            exprs.append(arg.strip())
        idx = found + len("ret.add(")
    if exprs:
        return exprs
    # `return new String[] { ... };`
    m = re.search(r"return\s+new\s+String\s*\[\]\s*\{", body)
    if m:
        open_index = body.index("{", m.end() - 1)
        close_index = find_matching_brace(body, open_index)
        inner = body[open_index + 1 : close_index]
        return split_top_level_commas(inner)
    return exprs


def extract_patterns(legacy, class_name, source, groups, host, annotation_urls):
    if annotation_urls:
        return rewrite_patterns(annotation_urls, class_name)
    body = find_method(source, "getAnnotationUrls")
    if body is None:
        raise ValueError(f"{class_name}: no getAnnotationUrls")
    if "buildAnnotationUrls(" in body and "ret.add" not in body:
        call_arg = parse_call_arg(body, "buildAnnotationUrls")
        builder = find_method(source, "buildAnnotationUrls")
        if builder is None:
            raise ValueError(f"{class_name}: buildAnnotationUrls missing")
        build_body = builder
    else:
        build_body = body
    # Resolve simple local variables in the builder body (`final String host = getHostsPattern();`).
    env = {}
    for m in re.finditer(r"(?:final\s+)?String\s+(\w+)\s*=\s*([^;]+);", build_body):
        name, rhs = m.group(1), m.group(2)
        try:
            env[name] = eval_expr(
                rhs, env, groups, None, host, source, legacy, class_name
            )
        except ValueError:
            continue
    exprs = collect_add_expressions(build_body)
    if not exprs:
        raise ValueError(f"{class_name}: no pattern expressions in builder")
    patterns = []
    for expr in exprs:
        uses_group = re.search(r"\b(domains|pluginDomains)\b", expr)
        if uses_group:
            for group in groups:
                pattern = eval_expr(
                    expr, env, groups, group, host, source, legacy, class_name
                )
                patterns.append(pattern)
        else:
            pattern = eval_expr(
                expr, env, groups, None, host, source, legacy, class_name
            )
            patterns.append(pattern)
    return rewrite_patterns(patterns, class_name)


def get_names(legacy, class_name, source, annotation_names, groups):
    if annotation_names:
        return annotation_names
    body = find_method(source, "getAnnotationNames")
    if body:
        literals = string_literals(body)
        if literals and "buildAnnotationNames" not in body:
            return literals
    return [groups[0][0]]


def extract_dead_domains(source):
    values = []
    for m in re.finditer(
        r"(?:deadDomains|deadDomain)\s*\.add\(\s*\"((?:\\.|[^\"\\])*)\"\s*\)", source
    ):
        value = unescape_java(m.group(1))
        if value not in values:
            values.append(value)
    return values


def method_body_optional(source, name):
    return find_method(source, name)


def method_returns_true(source, name):
    body = find_method(source, name)
    return bool(body and re.search(r"return\s+true\s*;", body))


def extract_referer(source, host, legacy, class_name):
    body = find_method(source, "prepareBrowser")
    if not body:
        return None
    m = re.search(r"getHeaders\(\)\.put\(\s*\"Referer\"\s*,\s*(.+?)\s*\)\s*;", body)
    if not m:
        return None
    expr = m.group(1).strip()
    if "getHost()" in expr:
        return eval_expr(expr, {}, [], None, host, source, legacy, class_name)
    literals = string_literals(expr)
    return literals[0] if literals else None


def resolve_helper_body(legacy, class_name, source, body, method_regex):
    m = re.search(method_regex, body)
    if not m:
        return body, class_name
    if m.lastindex and m.group(m.lastindex):
        target_class = m.group(m.lastindex)
        helper_name = m.group(m.lastindex - 1)
    else:
        target_class = class_name
        helper_name = m.group(m.lastindex)
    if target_class in ("this", "super"):
        target_source = source
        target_class = class_name
    else:
        target_source, _ = legacy.source(target_class, prefer_hoster=True)
    if target_source is None:
        return body, class_name
    target_body = find_method(target_source, helper_name)
    if target_body is None:
        return body, class_name
    return target_body, target_class


def extract_offline_fields(legacy, class_name, source, host):
    body = find_method(source, "isOffline")
    if body is None:
        return [], [], [], []
    # Delegated static helper either on the same class or another hoster/crawler.
    delegated = re.search(
        r"(?:return\s+)?(?:if\s*\(\s*)?(?:[A-Za-z0-9_.]*\.)?([A-Z][A-Za-z0-9_]*)\.(isOffline[A-Za-z0-9_]*)\(",
        body,
    )
    unqualified = re.search(r"\b(isOfflineStatic|isOffline404)\(", body)
    if delegated:
        target_class, helper_name = delegated.group(1), delegated.group(2)
        target_source, _ = legacy.source(target_class, prefer_hoster=True)
        if target_source is not None:
            helper_body = find_method(target_source, helper_name)
            if helper_body is not None:
                body = helper_body
    elif unqualified:
        helper_name = unqualified.group(1)
        helper_body = find_method(source, helper_name)
        if helper_body is not None:
            body = helper_body

    statuses = sorted({int(m.group(1)) for m in re.finditer(r"getResponseCode\(\)\s*==\s*(\d+)", body)})
    for m in re.finditer(r"(\d+)\s*==\s*(?:this\.)?br\.getHttpConnection\(\)\.getResponseCode\(\)", body):
        statuses.append(int(m.group(1)))
    statuses = sorted(set(statuses))

    body_markers = []
    body_lacks = []
    for m in re.finditer(
        r"(!)?\s*(?:this\.)?br\.containsHTML\(\s*\"((?:\\.|[^\"\\])*)\"\s*\)", body
    ):
        pattern = unescape_java(m.group(2))
        if m.group(1):
            if pattern not in body_lacks:
                body_lacks.append(pattern)
        elif pattern not in body_markers:
            body_markers.append(pattern)

    local_strings = {}
    for m in re.finditer(r"(?:final\s+)?String\s+(\w+)\s*=\s*\"((?:\\.|[^\"\\])*)\"\s*;", body):
        local_strings[m.group(1)] = unescape_java(m.group(2))
    url_contains = []
    for m in re.finditer(
        r"getURL\(\)\.contains\(\s*(?:\"((?:\\.|[^\"\\])*)\"|(\w+))\s*\)|"
        r"getRedirectLocation\(\)\.contains\(\s*(?:\"((?:\\.|[^\"\\])*)\"|(\w+))\s*\)|"
        r"endsWithCaseInsensitive\(\s*(?:this\.)?br\.getURL\(\)\s*,\s*\"((?:\\.|[^\"\\])*)\"\s*\)",
        body,
    ):
        value = None
        for idx, group in enumerate(m.groups(), start=1):
            if group is None:
                continue
            if idx in (1, 3, 5):
                value = unescape_java(group)
            else:
                value = local_strings.get(group)
            if value is not None:
                break
        if value is not None and value not in url_contains:
            url_contains.append(value)
    return statuses, body_markers, body_lacks, url_contains


def extract_regex_args(body, call_names=("br.getRegex",)):
    patterns = []
    for call in call_names:
        idx = 0
        while True:
            found = body.find(call + "(", idx)
            if found == -1:
                break
            arg = parse_call_arg(body[found:], call)
            if arg is not None:
                arg = arg.strip()
                if arg.startswith('"'):
                    patterns.append(unescape_java(arg[1:-1]))
                else:
                    patterns.append(("EXPR", arg))
            idx = found + len(call) + 1
    return patterns


def eval_regex_expr(expr, host, legacy, class_name, source):
    expr = expr.strip()
    terms = find_top_level_plus_terms(expr)
    out = []
    for term in terms:
        term = term.strip()
        if term.startswith('"'):
            out.append(unescape_java(term[1:-1]))
        elif "Regex.escape(br.getHost())" in term:
            out.append(regex_escape_domain(host))
        elif "Pattern.quote(br.getHost())" in term:
            out.append(regex_escape_domain(host))
        elif "Regex.escape(this.getHost())" in term:
            out.append(regex_escape_domain(host))
        else:
            raise ValueError(f"{class_name}: unsupported regex expr term {term!r}")
    return "".join(out)


def extract_selfhosted_markers(legacy, class_name, source, host):
    body = find_method(source, "isSelfhosted")
    if body is None:
        return []
    markers = []
    for m in re.finditer(
        r"(?<!!)\s*(?:this\.)?br\.containsHTML\(\s*\"((?:\\.|[^\"\\])*)\"\s*\)", body
    ):
        pattern = unescape_java(m.group(1))
        if pattern not in markers:
            markers.append(pattern)
    helper_call = re.search(
        r"([A-Za-z0-9_]+)\.(findDirecturl|getVideoID|findInternalID|getFiletitle|isSelfhostedContent)\(",
        body,
    )
    inline_regex = re.finditer(r"br\.getRegex\(", body)
    if helper_call:
        target_class = helper_call.group(1)
        helper_name = helper_call.group(2)
        target_source, _ = legacy.source(target_class, prefer_hoster=True)
        if target_source is None:
            raise ValueError(f"{class_name}: unresolved selfhosted helper {target_class}")
        helper_body = find_method(target_source, helper_name)
        if helper_body is None:
            raise ValueError(f"{class_name}: missing helper {helper_name}")
        for m in re.finditer(
            r"(?<!!)\s*(?:this\.)?br\.containsHTML\(\s*\"((?:\\.|[^\"\\])*)\"\s*\)",
            helper_body,
        ):
            pattern = unescape_java(m.group(1))
            if pattern not in markers:
                markers.append(pattern)
        for arg in extract_regex_args(helper_body):
            if isinstance(arg, tuple):
                pattern = eval_regex_expr(arg[1], host, legacy, class_name, target_source)
            else:
                pattern = arg
            if pattern not in markers:
                markers.append(pattern)
    elif "br.getRegex(" in body:
        for arg in extract_regex_args(body):
            if isinstance(arg, tuple):
                pattern = eval_regex_expr(arg[1], host, legacy, class_name, source)
            else:
                pattern = arg
            if pattern not in markers:
                markers.append(pattern)
    elif "Pattern.quote" in body:
        raise ValueError(f"{class_name}: dynamic Pattern.quote selfhosted needs hook")
    return markers


def extract_porn_title(legacy, class_name, source, host):
    body = find_method(source, "getFileTitle")
    if body is None:
        return None, None, False
    supported = re.search(
        r"new\s+Regex\(\s*param\.getCryptedUrl\(\)\s*,\s*this\.getSupportedLinks\(\)\s*\)\.getMatch\((\d+)\)",
        body,
    )
    if supported:
        group = int(supported.group(1)) + 1
        dashes = bool(re.search(r"\.replace\(\s*\"-\"\s*,\s*\" \"\s*\)", body))
        return None, group, dashes
    helper = re.search(
        r"([A-Z][A-Za-z0-9_]*)\.(getFileTitle|findFileTitle|getURLTitleCleaned)\(", body
    )
    if helper:
        target_class, helper_name = helper.group(1), helper.group(2)
        target_source, _ = legacy.source(target_class, prefer_hoster=True)
        if target_source is None:
            raise ValueError(f"{class_name}: unresolved title helper {target_class}")
        helper_body = find_method(target_source, helper_name)
        if helper_body is None:
            raise ValueError(f"{class_name}: missing title helper {helper_name}")
        regexes = [a for a in extract_regex_args(helper_body) if isinstance(a, str)]
        if len(regexes) == 1:
            return regexes[0], None, False
        raise ValueError(
            f"{class_name}: title helper {helper_name} has {len(regexes)} regexes; needs hook"
        )
    regexes = extract_regex_args(body)
    if len(regexes) == 1 and isinstance(regexes[0], str):
        return regexes[0], None, False
    raise ValueError(f"{class_name}: unsupported getFileTitle body; needs hook")


def extract_porn_deny_patterns(legacy, class_name, source, host, groups):
    body = find_method(source, "allowResult")
    if body is None:
        return []
    env = {}
    for m in re.finditer(r"(?:final\s+)?String\s+(\w+)\s*=\s*([^;]+);", body):
        env[m.group(1)] = m.group(2)
    deny = []
    idx = 0
    while True:
        found = body.find("url.matches(", idx)
        if found == -1:
            break
        arg = parse_call_arg(body[found:], "url.matches")
        if arg is not None:
            arg = arg.strip()
            if arg in env and env[arg].startswith('"'):
                pattern = eval_expr(
                    env[arg], {}, groups, groups[0], host, source, legacy, class_name
                )
            elif arg.startswith('"') or "+" in arg or "buildHostsPatternPart" in arg:
                # `this.getHost()` is per domain-group in legacy; cover every group's main host.
                host_terms = ("this.getHost()", "getHost()")
                if any(term in arg for term in host_terms):
                    for group in groups:
                        expr = arg
                        for term in host_terms:
                            expr = expr.replace(term, f'"{group[0]}"')
                        pattern = eval_expr(
                            expr, {}, groups, group, group[0], source, legacy, class_name
                        )
                        if pattern not in deny:
                            deny.append(pattern)
                else:
                    pattern = eval_expr(
                        arg, {}, groups, groups[0], host, source, legacy, class_name
                    )
                    if pattern not in deny:
                        deny.append(pattern)
            else:
                pattern = arg
            if pattern not in deny:
                deny.append(pattern)
        idx = found + len("url.matches(")
    return deny


def parse_porn_embed(legacy, class_name):
    source = legacy.decrypter_source(class_name)
    annotation_names, annotation_urls = extract_annotation(source)
    groups = extract_groups(legacy, class_name, source, annotation_names)
    names = get_names(legacy, class_name, source, annotation_names, groups)
    host = names[0]
    patterns = extract_patterns(legacy, class_name, source, groups, host, annotation_urls)
    hooks = class_name if class_name in PORN_EMBED_HOOKS else None
    hook_names = set(PORN_EMBED_HOOKS[class_name].split(",")) if hooks else set()

    dead_domains = extract_dead_domains(source)
    referer = extract_referer(source, host, legacy, class_name)
    return_redirect = method_returns_true(source, "returnRedirectToUnsupportedLinkAsResult")
    assume_selfhosted = method_returns_true(source, "assumeSelfhostedContentOnNoResults")
    assume_offline = method_returns_true(source, "assumeOfflineOnNoResults")

    if "is_offline" in hook_names:
        offline_statuses, offline_markers, offline_lacks, offline_urls = [], [], [], []
    else:
        offline_statuses, offline_markers, offline_lacks, offline_urls = extract_offline_fields(
            legacy, class_name, source, host
        )
        # Engine default when empty is [404, 410]; legacy subclasses generally only check 404.
        if not offline_statuses:
            offline_statuses = [404]

    if "is_selfhosted" in hook_names:
        selfhosted_markers = []
    else:
        selfhosted_markers = extract_selfhosted_markers(legacy, class_name, source, host)

    if "file_title" in hook_names:
        title_regex, title_url_group, title_url_dashes = None, None, False
    else:
        title_regex, title_url_group, title_url_dashes = extract_porn_title(
            legacy, class_name, source, host
        )

    deny_patterns = extract_porn_deny_patterns(legacy, class_name, source, host, groups)
    return {
        "class": class_name,
        "host": host,
        "patterns": patterns,
        "dead_domains": dead_domains,
        "referer": referer,
        "return_redirect": return_redirect,
        "assume_selfhosted": assume_selfhosted,
        "assume_offline": assume_offline,
        "offline_statuses": offline_statuses,
        "offline_markers": offline_markers,
        "offline_lacks": offline_lacks,
        "offline_urls": offline_urls,
        "selfhosted_markers": selfhosted_markers,
        "title_regex": title_regex,
        "title_url_group": title_url_group,
        "title_url_dashes": title_url_dashes,
        "deny_patterns": deny_patterns,
        "hook": hooks,
    }


def extract_adlink_special_referer(source):
    body = find_method(source, "getSpecialReferer")
    if body is None:
        return None
    m = re.search(r"return\s+\"((?:\\.|[^\"\\])*)\"\s*;", body)
    if m:
        return unescape_java(m.group(1))
    return None


def extract_adlink_replacements(source):
    body = find_method(source, "getContentURL")
    if body is None:
        body = find_method(source, "handlePreCrawlProcess")
    if body is None:
        return []
    if "Browser.getHost" in body:
        return []
    replacements = []
    for m in re.finditer(
        r"\.replace(?:First)?\(\s*\"((?:\\.|[^\"\\])*)\"\s*,\s*\"((?:\\.|[^\"\\])*)\"\s*\)",
        body,
    ):
        source_val = unescape_java(m.group(1))
        target_val = unescape_java(m.group(2))
        if source_val.startswith("(?i)"):
            source_val = source_val[4:]
        pair = (source_val, target_val)
        if pair not in replacements:
            replacements.append(pair)
    return replacements


def extract_adlink_skippable(source, field):
    pattern = (
        r"domains_"
        + field
        + r"_skippable\s*=\s*Arrays\.asList\(\s*new\s+String\[\]\s*\{([^}]*)\}\s*\)"
    )
    m = re.search(pattern, source)
    if not m:
        return []
    return string_literals(m.group(1))


def parse_adlink(legacy, class_name):
    source = legacy.decrypter_source(class_name)
    annotation_names, annotation_urls = extract_annotation(source)
    if not annotation_names:
        body = find_method(source, "getAnnotationNames")
        if body:
            literals = string_literals(body)
            if literals and "buildAnnotationNames" not in body:
                annotation_names = literals
    groups = extract_groups(legacy, class_name, source, annotation_names)
    names = get_names(legacy, class_name, source, annotation_names, groups)
    host = names[0]
    patterns = extract_patterns(legacy, class_name, source, groups, host, annotation_urls)
    return {
        "class": class_name,
        "host": host,
        "patterns": patterns,
        "dead_domains": extract_dead_domains(source),
        "special_referer": extract_adlink_special_referer(source),
        "replacements": extract_adlink_replacements(source),
        "waittime_skippable": extract_adlink_skippable(source, "waittime"),
        "captcha_skippable": extract_adlink_skippable(source, "captcha"),
        "hook": class_name if class_name in ADLINK_HOOKS else None,
    }


def parse_pastebin(legacy, class_name):
    source = legacy.decrypter_source(class_name)
    annotation_names, annotation_urls = extract_annotation(source)
    groups = extract_groups(legacy, class_name, source, annotation_names)
    names = get_names(legacy, class_name, source, annotation_names, groups)
    host = names[0]
    patterns = extract_patterns(legacy, class_name, source, groups, host, annotation_urls)
    config = {
        "class": class_name,
        "host": host,
        "patterns": patterns,
        "fid_pattern": patterns[0],
        "not_found_statuses": [],
        "not_found_markers": [],
        "text_regex": None,
        "fallback_text_regexes": [],
        "title_regex": None,
        "username_regex": None,
        "description_regex": None,
        "date_regex": None,
        "direct_marker": None,
        "direct_template": None,
        "hook": class_name if class_name in PASTEBIN_HOOKS else None,
    }
    if config["hook"]:
        return config
    body = find_method(source, "crawlMetadata")
    if body is None:
        raise ValueError(f"{class_name}: crawlMetadata missing")
    statuses = sorted(
        {int(m.group(1)) for m in re.finditer(r"getResponseCode\(\)\s*==\s*(\d+)", body)}
    )
    config["not_found_statuses"] = statuses or [404]
    markers = []
    for m in re.finditer(r"containsHTML\(\s*\"((?:\\.|[^\"\\])*)\"\s*\)", body):
        value = unescape_java(m.group(1))
        if value not in markers and "downloadurl" not in m.group(0):
            markers.append(value)
    regex_args = []
    for m in re.finditer(r"(?:br|this\.br)\.getRegex\(\s*\"((?:\\.|[^\"\\])*)\"", body):
        regex_args.append(unescape_java(m.group(1)))
    for m in re.finditer(r"new\s+Regex\(\s*\w+\s*,\s*\"((?:\\.|[^\"\\])*)\"", body):
        regex_args.append(unescape_java(m.group(1)))

    if class_name == "LnkAcbIm":
        config["not_found_markers"] = markers
        config["text_regex"] = regex_args[0]
    elif class_name == "TextupFr":
        config["not_found_markers"] = markers
        config["text_regex"] = regex_args[0]
        config["username_regex"] = regex_args[1]
        config["title_regex"] = regex_args[2]
    elif class_name == "AnotepadComCrawler":
        config["not_found_markers"] = markers
        # Order in legacy crawlMetadata: title, plaintext link, plaintext div, note_content, richtext.
        config["title_regex"] = regex_args[0]
        config["text_regex"] = regex_args[1]
        config["fallback_text_regexes"] = [regex_args[2], regex_args[-1]]
        line = re.search(r"final\s+String\s+downloadurl\s*=\s*([^;]+);", body)
        if not line:
            raise ValueError("AnotepadComCrawler: downloadurl line missing")
        expr = line.group(1).strip()
        parts = find_top_level_plus_terms(expr)
        if len(parts) < 3:
            # String concat may be grouped by a single top-level split if expression contains `+`.
            parts = find_top_level_plus_terms(expr)
        prefix = unescape_java(parts[0].strip()[1:-1])
        suffix = unescape_java(parts[-1].strip()[1:-1])
        config["direct_marker"] = (
            re.escape(prefix).replace("\\/", "/")
            + "[a-z0-9]+"
            + re.escape(suffix).replace("\\?", r"\?")
        )
        config["direct_template"] = "https://{host}" + prefix + "{fid}" + suffix
    else:
        raise ValueError(f"{class_name}: unexpected config-only pastebin")
    return config


def emit_porn_embed(spec):
    lines = []
    lines.append("    (")
    lines.append("        PornEmbedConfig {")
    lines.append(f"            id: {rust_str(spec['class'])}.to_string(),")
    lines.append(f"            name: {rust_str(spec['class'])}.to_string(),")
    lines.append(f"            host: {rust_str(spec['host'])}.to_string(),")
    lines.append(f"            url_patterns: {rust_str_vec(spec['patterns'])},")
    lines.append(f"            dead_domains: {rust_str_vec(spec['dead_domains'])},")
    lines.append(f"            referer: {rust_opt_string(spec['referer'])},")
    lines.append(
        f"            return_redirect_to_unsupported_link: {str(spec['return_redirect']).lower()},"
    )
    lines.append(
        f"            assume_selfhosted_on_no_results: {str(spec['assume_selfhosted']).lower()},"
    )
    lines.append(
        f"            assume_offline_on_no_results: {str(spec['assume_offline']).lower()},"
    )
    statuses = spec["offline_statuses"]
    lines.append(
        "            offline_statuses: "
        + ("Vec::new()" if not statuses else "vec![" + ", ".join(str(s) for s in statuses) + "]")
        + ","
    )
    lines.append(f"            offline_markers: {rust_str_vec(spec['offline_markers'])},")
    lines.append(f"            offline_url_contains: {rust_str_vec(spec['offline_urls'])},")
    lines.append(f"            selfhosted_markers: {rust_str_vec(spec['selfhosted_markers'])},")
    lines.append(f"            title_regex: {rust_opt_string(spec['title_regex'])},")
    lines.append(
        "            title_url_group: "
        + ("None" if spec["title_url_group"] is None else f"Some({spec['title_url_group']})")
        + ","
    )
    lines.append(
        f"            title_url_replace_dashes: {str(spec['title_url_dashes']).lower()},"
    )
    lines.append(
        f"            embed_deny_patterns: {rust_str_vec(spec['deny_patterns'])},")
    lines.append(
        f"            offline_if_body_lacks: {rust_str_vec(spec['offline_lacks'])},")
    lines.append("            ..Default::default()")
    lines.append("        },")
    lines.append(f"        {rust_opt_str(spec['hook'])},")
    lines.append("    ),")
    return "\n".join(lines)


def emit_adlink(spec):
    lines = []
    lines.append("    (")
    lines.append("        AdLinkFlyConfig {")
    lines.append(f"            id: {rust_str(spec['class'])}.to_string(),")
    lines.append(f"            name: {rust_str(spec['class'])}.to_string(),")
    lines.append(f"            host: {rust_str(spec['host'])}.to_string(),")
    lines.append(f"            url_patterns: {rust_str_vec(spec['patterns'])},")
    lines.append(f"            dead_domains: {rust_str_vec(spec['dead_domains'])},")
    lines.append(f"            special_referer: {rust_opt_string(spec['special_referer'])},")
    lines.append(
        f"            content_url_replacements: {rust_replacements(spec['replacements'])},")
    lines.append(
        f"            waittime_skippable_hosts: {rust_str_vec(spec['waittime_skippable'])},")
    lines.append(
        f"            captcha_skippable_hosts: {rust_str_vec(spec['captcha_skippable'])},")
    lines.append("            ..Default::default()")
    lines.append("        },")
    lines.append(f"        {rust_opt_str(spec['hook'])},")
    lines.append("    ),")
    return "\n".join(lines)


def emit_pastebin(spec):
    lines = []
    lines.append("    (")
    lines.append("        PastebinConfig {")
    lines.append(f"            id: {rust_str(spec['class'])}.to_string(),")
    lines.append(f"            name: {rust_str(spec['class'])}.to_string(),")
    lines.append(f"            host: {rust_str(spec['host'])}.to_string(),")
    lines.append(f"            url_patterns: {rust_str_vec(spec['patterns'])},")
    lines.append(f"            fid_pattern: {rust_str(spec['fid_pattern'])}.to_string(),")
    statuses = spec["not_found_statuses"]
    lines.append(
        "            not_found_statuses: "
        + ("Vec::new()" if not statuses else "vec![" + ", ".join(str(s) for s in statuses) + "]")
        + ","
    )
    lines.append(f"            not_found_markers: {rust_str_vec(spec['not_found_markers'])},")
    lines.append(f"            text_regex: {rust_opt_string(spec['text_regex'])},")
    lines.append(
        f"            fallback_text_regexes: {rust_str_vec(spec['fallback_text_regexes'])},")
    lines.append(f"            title_regex: {rust_opt_string(spec['title_regex'])},")
    lines.append(f"            username_regex: {rust_opt_string(spec['username_regex'])},")
    lines.append(f"            description_regex: {rust_opt_string(spec['description_regex'])},")
    lines.append(f"            date_regex: {rust_opt_string(spec['date_regex'])},")
    lines.append(
        f"            direct_download_marker: {rust_opt_string(spec['direct_marker'])},")
    lines.append(
        f"            direct_download_url_template: {rust_opt_string(spec['direct_template'])},")
    lines.append("            ..Default::default()")
    lines.append("        },")
    lines.append(f"        {rust_opt_str(spec['hook'])},")
    lines.append("    ),")
    return "\n".join(lines)


HEADER = '''//! Generated Tier 1 family overlays for legacy decrypter subclasses.
//!
//! Generated by `crates/rd-plugins/generators/generate_family_overlays.py` from the
//! read-only legacy JDownloader source. Do not edit by hand; rerun the generator.
//!
//! Covers concrete subclasses of `PornEmbedParser`, `MightyScriptAdLinkFly` and
//! `AbstractPastebinCrawler`. Sites whose legacy flow needs hand-ported hooks reference
//! those hooks by class name; see `family_hooks`.

use std::sync::Arc;

use rd_plugin_api::{DecrypterPlugin, PluginManifest};

use crate::adlinkfly::{
    adlinkfly_manifest, AdLinkFlyConfig, AdLinkFlyPlugin,
};
use crate::family_hooks;
use crate::pastebin::{pastebin_manifest, PastebinConfig, PastebinPlugin};
use crate::porn_embed::{
    porn_embed_manifest, PornEmbedConfig, PornEmbedPlugin,
};

/// Tier 1 subclasses intentionally not registered (no honest config/hook port yet).
pub const UNIMPLEMENTED: &[(&str, &str)] = &[
'''

FOOTER = '''];

/// Configured `PornEmbedParser` overlays.
pub fn porn_embed_overlays() -> Vec<(PornEmbedConfig, Option<&'static str>)> {
    vec![
__PORN_EMBED__
    ]
}

/// Configured `MightyScriptAdLinkFly` overlays.
pub fn adlinkfly_overlays() -> Vec<(AdLinkFlyConfig, Option<&'static str>)> {
    vec![
__ADLINK__
    ]
}

/// Configured `AbstractPastebinCrawler` overlays.
pub fn pastebin_overlays() -> Vec<(PastebinConfig, Option<&'static str>)> {
    vec![
__PASTEBIN__
    ]
}

/// Manifests and plugin instances for every generated family overlay.
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    let mut plugins: Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> = Vec::new();
    for (config, hook) in porn_embed_overlays() {
        let manifest = porn_embed_manifest(&config);
        let plugin: Arc<dyn DecrypterPlugin> = match hook {
            Some(name) => Arc::new(PornEmbedPlugin::with_overrides(
                config,
                family_hooks::porn_embed_hook(name),
            )),
            None => Arc::new(PornEmbedPlugin::new(config)),
        };
        plugins.push((manifest, plugin));
    }
    for (config, hook) in adlinkfly_overlays() {
        let manifest = adlinkfly_manifest(&config);
        let plugin: Arc<dyn DecrypterPlugin> = match hook {
            Some(name) => Arc::new(AdLinkFlyPlugin::with_overrides(
                config,
                family_hooks::adlinkfly_hook(name),
            )),
            None => Arc::new(AdLinkFlyPlugin::new(config)),
        };
        plugins.push((manifest, plugin));
    }
    for (config, hook) in pastebin_overlays() {
        let manifest = pastebin_manifest(&config);
        let plugin: Arc<dyn DecrypterPlugin> = match hook {
            Some(name) => Arc::new(PastebinPlugin::with_hooks(
                config,
                family_hooks::pastebin_hook(name),
            )),
            None => Arc::new(PastebinPlugin::new(config)),
        };
        plugins.push((manifest, plugin));
    }
    plugins
}

#[cfg(test)]
#[path = "family_overlays_tests.rs"]
mod tests;
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--legacy", default="/root/RDownloader/JDownloader/src")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    legacy = Legacy(args.legacy)

    porn_classes = discover_subclasses(legacy, "PornEmbedParser")
    adlink_classes = discover_subclasses(legacy, "MightyScriptAdLinkFly")
    pastebin_classes = discover_subclasses(legacy, "AbstractPastebinCrawler")
    if len(porn_classes) != 25:
        raise SystemExit(f"expected 25 PornEmbedParser subclasses, found {len(porn_classes)}")
    if len(adlink_classes) != 12:
        raise SystemExit(
            f"expected 12 MightyScriptAdLinkFly subclasses, found {len(adlink_classes)}"
        )
    if len(pastebin_classes) != 7:
        raise SystemExit(
            f"expected 7 AbstractPastebinCrawler subclasses, found {len(pastebin_classes)}"
        )

    porn_specs = []
    for class_name in porn_classes:
        if class_name in SKIP_PORN_EMBED:
            continue
        porn_specs.append(parse_porn_embed(legacy, class_name))
    adlink_specs = [parse_adlink(legacy, c) for c in adlink_classes]
    pastebin_specs = [parse_pastebin(legacy, c) for c in pastebin_classes]

    skipped_lines = [
        f"    ({rust_str(name)}, {rust_str(reason)}),"
        for name, reason in sorted(SKIP_PORN_EMBED.items())
    ]
    output = (
        HEADER
        + "\n".join(skipped_lines)
        + "\n"
        + FOOTER.replace("__PORN_EMBED__", "\n".join(emit_porn_embed(s) for s in porn_specs))
        .replace("__ADLINK__", "\n".join(emit_adlink(s) for s in adlink_specs))
        .replace("__PASTEBIN__", "\n".join(emit_pastebin(s) for s in pastebin_specs))
    )
    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(output, encoding="utf-8")
    if shutil.which("rustfmt"):
        subprocess.run(
            ["rustfmt", "--edition", "2021", str(out_path)],
            check=True,
        )
    print(
        f"wrote {out_path}: porn_embed={len(porn_specs)} adlinkfly={len(adlink_specs)} "
        f"pastebin={len(pastebin_specs)} skipped={len(SKIP_PORN_EMBED)}"
    )


if __name__ == "__main__":
    main()
