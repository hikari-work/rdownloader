//! Small Java source evaluator for legacy plugin metadata methods.
//!
//! Legacy `@DecrypterPlugin`/`@HostPlugin` annotations are usually empty; names, URL patterns and
//! domain groups come from static `getPluginDomains()`, `getAnnotationNames()` and
//! `getAnnotationUrls()`/`buildAnnotationUrls(...)` methods. This module evaluates the small
//! statement/expression subset those methods use (string concatenation, constants, loops over
//! domain arrays, `buildHostsPatternPart`, `Pattern.quote`, `String.format`, simple helpers) so
//! the scanner resolves generated metadata instead of annotation literals only.

use std::collections::BTreeMap;

use regex::escape as regex_escape;

use crate::inventory::{matching_delim, parse_string_at, skip_char, skip_string, skip_ws};

/// Legacy plugin kind for a scanned source class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassKind {
    Hoster,
    Decrypter,
    Helper,
}

/// One scanned Java class available to the metadata evaluator.
#[derive(Debug, Clone)]
pub(crate) struct SourceClass {
    pub kind: ClassKind,
    pub rel: String,
    pub clean: String,
    pub class_name: String,
    pub fqcn: String,
    pub extends: Option<String>,
    pub is_abstract: bool,
}

/// Index of legacy classes for cross-file metadata resolution.
pub(crate) struct ClassIndex {
    classes: Vec<SourceClass>,
    by_name: BTreeMap<String, usize>,
    by_fqcn: BTreeMap<String, usize>,
}

impl ClassIndex {
    pub fn new(classes: Vec<SourceClass>) -> Self {
        let mut by_name = BTreeMap::new();
        let mut by_fqcn = BTreeMap::new();
        for (idx, class) in classes.iter().enumerate() {
            by_fqcn.insert(class.fqcn.clone(), idx);
            // Prefer hoster/decrypter classes over helper duplicates on simple-name collisions.
            let entry = by_name.entry(class.class_name.clone());
            match entry {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(idx);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if classes[*slot.get()].kind == ClassKind::Helper
                        && class.kind != ClassKind::Helper
                    {
                        slot.insert(idx);
                    }
                }
            }
        }
        Self {
            classes,
            by_name,
            by_fqcn,
        }
    }

    pub fn class(&self, idx: usize) -> &SourceClass {
        &self.classes[idx]
    }

    pub fn lookup(&self, name: &str) -> Option<usize> {
        let trimmed = name.trim();
        if let Some(idx) = self.by_fqcn.get(trimmed) {
            return Some(*idx);
        }
        let simple = trimmed
            .rsplit('.')
            .next()
            .unwrap_or(trimmed)
            .trim_end_matches(".class");
        self.by_name.get(simple).copied()
    }

    /// Resolve the legacy family core name for a class (`XFileSharingProBasic`, `YetiShareCore`,
    /// `KernelVideoSharingComV2`) by walking the superclass chain inside the scanned source.
    pub fn family_of(&self, idx: usize) -> Option<String> {
        let mut current = Some(idx);
        let mut seen = 0usize;
        while let Some(class_idx) = current {
            if seen > 16 {
                break;
            }
            seen += 1;
            let class = &self.classes[class_idx];
            if matches!(
                class.class_name.as_str(),
                "XFileSharingProBasic" | "YetiShareCore" | "KernelVideoSharingComV2"
            ) {
                return Some(class.class_name.clone());
            }
            if let Some(parent) = class.extends.as_deref() {
                if matches!(
                    parent.rsplit('.').next().unwrap_or(parent),
                    "XFileSharingProBasic" | "YetiShareCore" | "KernelVideoSharingComV2"
                ) {
                    return Some(parent.rsplit('.').next().unwrap_or(parent).to_string());
                }
            }
            current = class
                .extends
                .as_deref()
                .and_then(|parent| self.lookup(parent));
        }
        None
    }

    /// Evaluate `getPluginDomains()` to domain groups (`String[]` per emitted plugin instance).
    pub fn resolve_domains(&self, idx: usize) -> Option<Vec<Vec<String>>> {
        let mut interp = Interp::new(self);
        let result = interp.call_method(idx, "getPluginDomains", &[]);
        match result? {
            Val::Groups(groups) => Some(groups),
            Val::GroupsList(groups) => Some(groups),
            Val::Arr(domains) if !domains.is_empty() => Some(vec![domains]),
            _ => None,
        }
    }

    /// Evaluate `getAnnotationNames()` when present.
    pub fn resolve_names(&self, idx: usize) -> Option<Vec<String>> {
        let mut interp = Interp::new(self);
        if let Some(names) = interp.call_method(idx, "getAnnotationNames", &[]) {
            match names {
                Val::Arr(names) | Val::StrList(names) if !names.is_empty() => return Some(names),
                _ => {}
            }
        }
        self.resolve_site_data_names(idx)
    }

    /// `SimpleHtmlBasedGalleryPlugin` takes annotation names from its static `SITE_DATA` table.
    fn resolve_site_data_names(&self, idx: usize) -> Option<Vec<String>> {
        let class = &self.classes[idx];
        if !class.clean.contains("new SiteData(") {
            return None;
        }
        let mut names = Vec::new();
        let mut interp = Interp::new(self);
        let mut pos = 0;
        while let Some(found) = class.clean[pos..].find("new SiteData(") {
            let start = pos + found + "new SiteData(".len();
            let close = matching_delim(&class.clean, start - 1, b'(', b')')?;
            let inner = &class.clean[start..close];
            let args = split_top_level(inner, ',');
            if !args.is_empty() {
                let mut env = Env::default();
                if let Val::Arr(hosts) = interp.eval_expr(idx, args[0].trim(), &mut env) {
                    if let Some(first) = hosts.first() {
                        names.push(first.clone());
                    }
                }
            }
            pos = close + 1;
        }
        if names.is_empty() {
            None
        } else {
            Some(names)
        }
    }

    /// Evaluate `getAnnotationUrls()` when present.
    pub fn resolve_urls(&self, idx: usize) -> Option<Vec<String>> {
        if let Some(urls) = self.resolve_site_data_urls(idx) {
            return Some(urls);
        }
        let mut interp = Interp::new(self);
        match interp.call_method(idx, "getAnnotationUrls", &[])? {
            Val::Arr(urls) | Val::StrList(urls) => Some(urls),
            _ => None,
        }
    }

    /// `SimpleHtmlBasedGalleryPlugin` builds its patterns from a static `SITE_DATA` table.
    fn resolve_site_data_urls(&self, idx: usize) -> Option<Vec<String>> {
        let class = &self.classes[idx];
        if !class.clean.contains("new SiteData(") {
            return None;
        }
        let mut urls = Vec::new();
        let mut interp = Interp::new(self);
        let prefix = interp
            .class_constants(idx)
            .get("HTTPS_WWW_REGEX_PREFIX")
            .and_then(|v| match v {
                Val::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "https?://(?:www\\.)?".to_string());
        let mut pos = 0;
        while let Some(found) = class.clean[pos..].find("new SiteData(") {
            let start = pos + found + "new SiteData(".len();
            let close = matching_delim(&class.clean, start - 1, b'(', b')')?;
            let inner = &class.clean[start..close];
            let args = split_top_level(inner, ',');
            if args.len() >= 4 {
                let mut env = Env::default();
                let hosts = match interp.eval_expr(idx, args[0].trim(), &mut env) {
                    Val::Arr(hosts) => hosts,
                    _ => {
                        pos = close + 1;
                        continue;
                    }
                };
                let gallery = val_str(&interp.eval_expr(idx, args[1].trim(), &mut env))?;
                let galleries_val = interp.eval_expr(idx, args[2].trim(), &mut env);
                let galleries = match galleries_val {
                    Val::Str(s) => Some(s),
                    _ => None,
                };
                let host_pattern = if hosts.len() == 1 {
                    hosts[0].replace('.', "\\.")
                } else {
                    format!(
                        "({})",
                        hosts
                            .iter()
                            .map(|h| h.replace('.', "\\."))
                            .collect::<Vec<_>>()
                            .join("|")
                    )
                };
                let suffix = match galleries {
                    Some(g) if !g.is_empty() && g != "null" => format!("({gallery}|{g})"),
                    _ => gallery,
                };
                urls.push(format!("{prefix}{host_pattern}{suffix}"));
            }
            pos = close + 1;
        }
        if urls.is_empty() {
            None
        } else {
            Some(urls)
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Env {
    vars: BTreeMap<String, Val>,
}

impl Env {
    fn get(&self, name: &str) -> Option<&Val> {
        self.vars.get(name)
    }
    fn set(&mut self, name: &str, value: Val) {
        self.vars.insert(name.to_string(), value);
    }
}

#[derive(Debug, Clone)]
enum Val {
    Str(String),
    Int(i64),
    Bool(bool),
    Arr(Vec<String>),
    Groups(Vec<Vec<String>>),
    StrList(Vec<String>),
    GroupsList(Vec<Vec<String>>),
    Sb(String),
    Pattern(String),
    Class(String),
    Unknown,
}

#[derive(Debug, Clone)]
struct MethodDef {
    name: String,
    params: Vec<String>,
    body: String,
}

enum Control {
    Normal,
    Return(Val),
    Break,
}

const MAX_DEPTH: usize = 24;
const MAX_LOOP: usize = 4096;

struct Interp<'a> {
    index: &'a ClassIndex,
    depth: usize,
    stack: Vec<(usize, String)>,
    constants: BTreeMap<usize, BTreeMap<String, Val>>,
    methods: BTreeMap<usize, Vec<MethodDef>>,
}

impl<'a> Interp<'a> {
    fn new(index: &'a ClassIndex) -> Self {
        Self {
            index,
            depth: 0,
            stack: Vec::new(),
            constants: BTreeMap::new(),
            methods: BTreeMap::new(),
        }
    }

    fn lookup_var_or_const(&mut self, idx: usize, ident: &str, env: &Env) -> Option<Val> {
        if let Some(value) = env.get(ident) {
            return Some(value.clone());
        }
        self.class_constants(idx).get(ident).cloned()
    }

    fn class_constants(&mut self, idx: usize) -> BTreeMap<String, Val> {
        if let Some(found) = self.constants.get(&idx) {
            return found.clone();
        }
        let values = parse_class_constants(self.index.class(idx));
        self.constants.insert(idx, values.clone());
        values
    }

    fn class_methods(&mut self, idx: usize) -> Vec<MethodDef> {
        if let Some(found) = self.methods.get(&idx) {
            return found.clone();
        }
        let values = parse_class_methods(self.index.class(idx));
        self.methods.insert(idx, values.clone());
        values
    }

    fn find_method(&mut self, idx: usize, name: &str) -> Option<MethodDef> {
        self.class_methods(idx)
            .into_iter()
            .find(|method| method.name == name)
    }

    fn call_method(&mut self, idx: usize, name: &str, args: &[Val]) -> Option<Val> {
        let class = self.index.class(idx);
        if let Some(value) = builtin_static(&class.class_name, name, args) {
            return Some(value);
        }
        if let Some(value) = self.call_global_builtin(idx, name, args) {
            return Some(value);
        }
        if self.depth >= MAX_DEPTH {
            return None;
        }
        let key = (idx, name.to_string());
        if self.stack.contains(&key) {
            return None;
        }
        let Some(method) = self.find_method(idx, name) else {
            let mut parent = class.extends.clone();
            while let Some(parent_name) = parent {
                if let Some(value) = family_static(&parent_name, name, args) {
                    return Some(value);
                }
                parent = self
                    .index
                    .lookup(&parent_name)
                    .and_then(|idx| self.index.class(idx).extends.clone());
            }
            return None;
        };
        let mut env = Env::default();
        for (i, param) in method.params.iter().enumerate() {
            if let Some(value) = args.get(i) {
                env.set(param, value.clone());
            }
        }
        self.depth += 1;
        self.stack.push(key);
        let control = self.exec_block(idx, &method.body, &mut env);
        self.stack.pop();
        self.depth -= 1;
        match control {
            Control::Return(value) => Some(value),
            _ => None,
        }
    }

    fn call_global_builtin(&mut self, _idx: usize, name: &str, args: &[Val]) -> Option<Val> {
        match name {
            "buildHostsPatternPart" => {
                let domains = match args.first()? {
                    Val::Arr(domains) => domains.clone(),
                    Val::Str(domain) => vec![domain.clone()],
                    _ => return None,
                };
                let parts: Vec<String> =
                    domains.iter().map(|domain| regex_escape(domain)).collect();
                Some(Val::Str(format!("(?:{})", parts.join("|"))))
            }
            "buildAnnotationNames" => {
                let names = match args.first()? {
                    Val::Groups(groups) | Val::GroupsList(groups) => groups
                        .iter()
                        .filter_map(|group| group.first().cloned())
                        .collect(),
                    Val::Arr(names) => names.clone(),
                    _ => return None,
                };
                Some(Val::Arr(names))
            }
            _ => None,
        }
    }

    fn exec_block(&mut self, idx: usize, src: &str, env: &mut Env) -> Control {
        let bytes = src.as_bytes();
        let mut pos = 0;
        while pos < bytes.len() {
            pos = skip_ws(bytes, pos);
            if pos >= bytes.len() {
                break;
            }
            let rest = &src[pos..];
            if rest.starts_with(';') {
                pos += 1;
                continue;
            }
            if rest.starts_with("//") {
                pos = rest.find('\n').map(|n| pos + n + 1).unwrap_or(bytes.len());
                continue;
            }
            if rest.starts_with('{') {
                let Some(close) = matching_delim(src, pos, b'{', b'}') else {
                    break;
                };
                let control = self.exec_block(idx, &src[pos + 1..close], env);
                match control {
                    Control::Return(v) => return Control::Return(v),
                    Control::Break => return Control::Break,
                    Control::Normal => {}
                }
                pos = close + 1;
                continue;
            }
            if let Some(after) = keyword(rest, "return") {
                let after = pos + after;
                let Some(end) = statement_end(src, after) else {
                    break;
                };
                let expr = src[after..end].trim();
                let value = if expr.is_empty() {
                    Val::Unknown
                } else {
                    self.eval_expr(idx, expr, env)
                };
                return Control::Return(value);
            }
            if let Some(after) = keyword(rest, "break") {
                let _ = statement_end(src, pos + after);
                return Control::Break;
            }
            if let Some(after) = keyword(rest, "for") {
                let ws = skip_ws(bytes, pos + after);
                if bytes.get(ws) != Some(&b'(') {
                    pos += after;
                    continue;
                }
                let Some(close) = matching_delim(src, ws, b'(', b')') else {
                    break;
                };
                let header = &src[ws + 1..close];
                let body_pos = skip_ws(bytes, close + 1);
                if bytes.get(body_pos) != Some(&b'{') {
                    break;
                }
                let Some(body_close) = matching_delim(src, body_pos, b'{', b'}') else {
                    break;
                };
                let body = &src[body_pos + 1..body_close];
                let control = self.exec_for(idx, header, body, env);
                if let Control::Return(v) = control {
                    return Control::Return(v);
                }
                pos = body_close + 1;
                continue;
            }
            if let Some(after) = keyword(rest, "if") {
                let ws = skip_ws(bytes, pos + after);
                if bytes.get(ws) != Some(&b'(') {
                    pos += after;
                    continue;
                }
                let Some(close) = matching_delim(src, ws, b'(', b')') else {
                    break;
                };
                let cond_text = &src[ws + 1..close];
                let cond = self.eval_cond(idx, cond_text, env);
                let (then_start, then_end) = match block_or_stmt(src, close + 1) {
                    Some(found) => found,
                    None => break,
                };
                let then_body = &src[then_start..then_end];
                let then_block = bytes.get(then_end) == Some(&b'}');
                let mut next_pos = if then_block { then_end + 1 } else { then_end };
                let after_block = skip_ws(bytes, next_pos);
                let has_else = keyword(&src[after_block..], "else").is_some();
                let else_body = if has_else {
                    let else_pos = after_block + "else".len();
                    if let Some((es, ee)) = block_or_stmt(src, else_pos) {
                        next_pos = if bytes.get(ee) == Some(&b'}') {
                            ee + 1
                        } else {
                            ee
                        };
                        Some(&src[es..ee])
                    } else {
                        None
                    }
                } else {
                    None
                };
                let run_then = cond.unwrap_or(false);
                let control = if run_then {
                    self.exec_block(idx, then_body, env)
                } else if let Some(body) = else_body {
                    self.exec_block(idx, body, env)
                } else {
                    Control::Normal
                };
                match control {
                    Control::Return(v) => return Control::Return(v),
                    Control::Break => return Control::Break,
                    Control::Normal => {}
                }
                pos = next_pos;
                continue;
            }
            let Some(end) = statement_end(src, pos) else {
                break;
            };
            let stmt = src[pos..end].trim();
            if !stmt.is_empty() {
                self.exec_simple(idx, stmt, env);
            }
            pos = end + 1;
        }
        Control::Normal
    }

    fn exec_for(&mut self, idx: usize, header: &str, body: &str, env: &mut Env) -> Control {
        let header = header.trim();
        // Enhanced for: `for (final Type name : iterable)`.
        if let Some((lhs, rhs)) = split_top_level_once(header, ":") {
            let var = last_ident(lhs);
            let iterable = self.eval_expr(idx, rhs.trim(), env);
            let items: Vec<Val> = match iterable {
                Val::Arr(values) | Val::StrList(values) => {
                    values.into_iter().map(Val::Str).collect()
                }
                Val::Groups(groups) | Val::GroupsList(groups) => {
                    groups.into_iter().map(Val::Arr).collect()
                }
                _ => return Control::Normal,
            };
            for item in items.into_iter().take(MAX_LOOP) {
                let Some(var) = var.clone() else {
                    break;
                };
                env.set(&var, item);
                match self.exec_block(idx, body, env) {
                    Control::Return(v) => return Control::Return(v),
                    Control::Break => break,
                    Control::Normal => {}
                }
            }
            return Control::Normal;
        }
        // Classic for: `for (int i = 0; i < N; i++)`.
        let parts: Vec<&str> = split_top_level(header, ';');
        if parts.len() != 3 {
            return Control::Normal;
        }
        let var = match parts[0].split('=').next().map(last_ident) {
            Some(Some(name)) => name,
            _ => return Control::Normal,
        };
        let start = match parts[0].split_once('=') {
            Some((_, rhs)) => match self.eval_expr(idx, rhs.trim(), env) {
                Val::Int(v) => v,
                _ => 0,
            },
            None => 0,
        };
        let cond = parts[1].trim();
        let (op, rhs) = if let Some((_, rhs)) = split_top_level_once(cond, "<=") {
            ("<=", rhs)
        } else if let Some((_, rhs)) = split_top_level_once(cond, "<") {
            ("<", rhs)
        } else {
            return Control::Normal;
        };
        let limit = match self.eval_expr(idx, rhs.trim(), env) {
            Val::Int(v) => v,
            _ => return Control::Normal,
        };
        let mut value = start;
        let mut count = 0usize;
        while (op == "<" && value < limit) || (op == "<=" && value <= limit) {
            if count >= MAX_LOOP {
                break;
            }
            count += 1;
            env.set(&var, Val::Int(value));
            match self.exec_block(idx, body, env) {
                Control::Return(v) => return Control::Return(v),
                Control::Break => break,
                Control::Normal => {}
            }
            value += 1;
        }
        Control::Normal
    }

    fn exec_simple(&mut self, idx: usize, stmt: &str, env: &mut Env) {
        let stmt = stmt.trim();
        if stmt.is_empty() {
            return;
        }
        // Increment/decrement: `i++;`, `i--;`.
        if let Some(var) = stmt.strip_suffix("++").or_else(|| stmt.strip_suffix("--")) {
            if let Some(name) = last_ident(var) {
                let delta = if stmt.ends_with("++") { 1 } else { -1 };
                let current = match env.get(&name) {
                    Some(Val::Int(i)) => *i,
                    _ => 0,
                };
                env.set(&name, Val::Int(current + delta));
            }
            return;
        }
        // Compound assignment: `name += expr`.
        if let Some(assign) = find_top_level(stmt, "+=") {
            let name = last_ident(&stmt[..assign]).unwrap_or_default();
            let rhs = self.eval_expr(idx, stmt[assign + 2..].trim(), env);
            let current = env.get(&name).cloned().unwrap_or(Val::Unknown);
            let value = match (current, rhs) {
                (Val::Str(mut a), b) => {
                    if let Some(b) = val_str(&b) {
                        a.push_str(&b);
                        Val::Str(a)
                    } else {
                        Val::Unknown
                    }
                }
                (Val::Sb(mut a), b) => {
                    if let Some(b) = val_str(&b) {
                        a.push_str(&b);
                        Val::Sb(a)
                    } else {
                        Val::Unknown
                    }
                }
                _ => Val::Unknown,
            };
            if !matches!(value, Val::Unknown) {
                env.set(&name, value);
            }
            return;
        }
        // Single assignment (possibly with declaration prefix).
        if let Some(assign) = find_assignment(stmt) {
            let lhs = stmt[..assign].trim();
            if lhs.ends_with(']') {
                if let Some(open) = lhs.find('[') {
                    let base = lhs[..open].trim();
                    if !base.contains('.') && !base.contains(' ') {
                        let inner = &lhs[open + 1..lhs.len() - 1];
                        let index = val_int(&self.eval_expr(idx, inner, env));
                        let rhs = self.eval_expr(idx, stmt[assign + 1..].trim(), env);
                        if let Some(rhs) = val_str(&rhs) {
                            if let Some(Val::Arr(items)) = env.vars.get_mut(base) {
                                let idx = index.max(0) as usize;
                                if idx < items.len() {
                                    items[idx] = rhs;
                                }
                            }
                        }
                        return;
                    }
                }
            }
            let name = last_ident(lhs).unwrap_or_default();
            if !name.is_empty() && !lhs.contains('.') {
                let rhs = self.eval_expr(idx, stmt[assign + 1..].trim(), env);
                env.set(&name, rhs);
                return;
            }
        }
        // Mutation call statement: `name.add(expr)`, `name.append(expr)`, `name.addAll(expr)`.
        if let Some((receiver, method, args_src)) = parse_call_statement(stmt) {
            let receiver = last_ident(&receiver).unwrap_or_default();
            let mut arg_vals = Vec::new();
            for arg in split_top_level(args_src, ',') {
                if arg.trim().is_empty() {
                    continue;
                }
                arg_vals.push(self.eval_expr(idx, arg.trim(), env));
            }
            match method.as_str() {
                "add" => {
                    if let Some(arg) = arg_vals.into_iter().next() {
                        self.mutate_add(env, &receiver, arg);
                    }
                }
                "addAll" => {
                    if let Some(arg) = arg_vals.into_iter().next() {
                        self.mutate_add_all(env, &receiver, arg);
                    }
                }
                "put" => {
                    if let Some(arg) = arg_vals.into_iter().next() {
                        if let Some(key) = val_str(&arg) {
                            match env.vars.get_mut(&receiver) {
                                Some(Val::StrList(keys)) => {
                                    if !keys.contains(&key) {
                                        keys.push(key);
                                    }
                                }
                                _ => {
                                    env.set(&receiver, Val::StrList(vec![key]));
                                }
                            }
                        }
                    }
                }
                "append" => {
                    if let Some(arg) = arg_vals.into_iter().next() {
                        if let Some(text) = val_str(&arg) {
                            if let Some(Val::Sb(buf) | Val::Str(buf)) = env.vars.get_mut(&receiver)
                            {
                                buf.push_str(&text);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn mutate_add(&mut self, env: &mut Env, receiver: &str, arg: Val) {
        match (env.vars.get_mut(receiver), arg) {
            (Some(Val::StrList(list)), Val::Str(s)) => list.push(s),
            (Some(Val::StrList(list)), Val::Arr(items)) => list.extend(items),
            (Some(Val::GroupsList(list)), Val::Arr(items)) => list.push(items),
            (Some(Val::Unknown), _) => {}
            _ => {}
        }
    }

    fn mutate_add_all(&mut self, env: &mut Env, receiver: &str, arg: Val) {
        match (env.vars.get_mut(receiver), arg) {
            (Some(Val::StrList(list)), Val::StrList(items)) => list.extend(items),
            (Some(Val::StrList(list)), Val::Arr(items)) => list.extend(items),
            (Some(Val::GroupsList(list)), Val::GroupsList(items)) => list.extend(items),
            (Some(Val::GroupsList(list)), Val::Groups(items)) => list.extend(items),
            _ => {}
        }
    }

    fn eval_cond(&mut self, idx: usize, cond: &str, env: &mut Env) -> Option<bool> {
        let cond = cond.trim();
        if let Some(rest) = cond.strip_prefix('!') {
            return self.eval_cond(idx, rest, env).map(|v| !v);
        }
        // Strip wrapping parens.
        if cond.starts_with('(') && matching_delim(cond, 0, b'(', b')') == Some(cond.len() - 1) {
            return self.eval_cond(idx, &cond[1..cond.len() - 1], env);
        }
        for op in ["==", "!=", ">=", "<=", ">", "<"] {
            if let Some((lhs, rhs)) = split_top_level_once(cond, op) {
                let lv = self.eval_expr(idx, lhs.trim(), env);
                let rv = self.eval_expr(idx, rhs.trim(), env);
                let result = match op {
                    "==" => val_str(&lv) == val_str(&rv),
                    "!=" => val_str(&lv) != val_str(&rv),
                    ">=" => val_int(&lv) >= val_int(&rv),
                    "<=" => val_int(&lv) <= val_int(&rv),
                    ">" => val_int(&lv) > val_int(&rv),
                    "<" => val_int(&lv) < val_int(&rv),
                    _ => return None,
                };
                return Some(result);
            }
        }
        match self.eval_expr(idx, cond, env) {
            Val::Bool(value) => Some(value),
            Val::Str(s) => Some(!s.is_empty()),
            Val::Unknown => None,
            _ => None,
        }
    }

    fn eval_expr(&mut self, idx: usize, expr: &str, env: &mut Env) -> Val {
        let expr = expr.trim();
        if expr.is_empty() {
            return Val::Unknown;
        }
        // Whole expression wrapped in parens.
        if expr.starts_with('(') && matching_delim(expr, 0, b'(', b')') == Some(expr.len() - 1) {
            return self.eval_expr(idx, &expr[1..expr.len() - 1], env);
        }
        // Ternary.
        if let Some(q) = find_top_level(expr, "?") {
            if let Some(colon) = find_top_level(&expr[q + 1..], ":") {
                let colon = q + 1 + colon;
                let cond = self.eval_cond(idx, &expr[..q], env).unwrap_or(true);
                return if cond {
                    self.eval_expr(idx, &expr[q + 1..colon], env)
                } else {
                    self.eval_expr(idx, &expr[colon + 1..], env)
                };
            }
        }
        // Concatenation (split on top-level `+`, ignoring unary signs and `++`).
        let parts = split_top_level_plus(expr);
        if parts.len() > 1 {
            let mut out = String::new();
            for part in parts {
                let value = self.eval_expr(idx, part, env);
                match val_str(&value) {
                    Some(text) => out.push_str(&text),
                    None => return Val::Unknown,
                }
            }
            return Val::Str(out);
        }
        // Comparison inside expression (e.g. passed as argument).
        if let Some(result) = self.try_compare(idx, expr, env) {
            return Val::Bool(result);
        }
        // New expression.
        if let Some(rest) = expr.strip_prefix("new ") {
            return self.eval_new(idx, rest.trim(), env);
        }
        // Literals.
        if expr.starts_with('"') {
            if let Some((text, next)) = parse_string_at(expr, 0) {
                if expr[next..].trim().is_empty() {
                    return Val::Str(text);
                }
            }
        }
        if let Ok(number) = expr.parse::<i64>() {
            return Val::Int(number);
        }
        // Postfix chain evaluation.
        self.eval_postfix(idx, expr, env)
    }

    fn try_compare(&mut self, idx: usize, expr: &str, env: &mut Env) -> Option<bool> {
        if expr.starts_with("new ") || expr.starts_with('"') {
            return None;
        }
        for op in ["==", "!=", ">=", "<=", ">", "<"] {
            if let Some(pos) = find_top_level(expr, op) {
                let lhs = expr[..pos].trim();
                let rhs = expr[pos + op.len()..].trim();
                let lv = self.eval_expr(idx, lhs, env);
                let rv = self.eval_expr(idx, rhs, env);
                return Some(match op {
                    "==" => val_str(&lv) == val_str(&rv),
                    "!=" => val_str(&lv) != val_str(&rv),
                    ">=" => val_int(&lv) >= val_int(&rv),
                    "<=" => val_int(&lv) <= val_int(&rv),
                    ">" => val_int(&lv) > val_int(&rv),
                    "<" => val_int(&lv) < val_int(&rv),
                    _ => return None,
                });
            }
        }
        None
    }

    fn eval_new(&mut self, idx: usize, rest: &str, env: &mut Env) -> Val {
        if rest.starts_with("String[") && !rest.starts_with("String[]") {
            let after = &rest["String[".len()..];
            let Some(close) = after.find(']') else {
                return Val::Unknown;
            };
            let size = val_int(&self.eval_expr(idx, after[..close].trim(), env));
            if size <= 0 || size > 100_000 {
                return Val::Unknown;
            }
            return Val::Arr(vec![String::new(); size as usize]);
        }
        if let Some(rest) = rest.strip_prefix("String[][]") {
            let after = rest.trim();
            let Some(open) = after.find('{') else {
                return Val::Unknown;
            };
            let Some(close) = matching_delim(after, open, b'{', b'}') else {
                return Val::Unknown;
            };
            let mut groups = Vec::new();
            for entry in split_top_level(&after[open + 1..close], ',') {
                if entry.trim().is_empty() {
                    continue;
                }
                if let Val::Arr(items) = self.eval_expr(idx, entry.trim(), env) {
                    groups.push(items);
                }
            }
            return Val::Groups(groups);
        }
        if let Some(rest) = rest.strip_prefix("String[]") {
            let after = rest.trim();
            let Some(open) = after.find('{') else {
                return Val::Unknown;
            };
            let Some(close) = matching_delim(after, open, b'{', b'}') else {
                return Val::Unknown;
            };
            let mut items = Vec::new();
            for entry in split_top_level(&after[open + 1..close], ',') {
                if entry.trim().is_empty() {
                    continue;
                }
                match val_str(&self.eval_expr(idx, entry.trim(), env)) {
                    Some(text) => items.push(text),
                    None => return Val::Unknown,
                }
            }
            return Val::Arr(items);
        }
        if let Some(rest) = rest.strip_prefix("ArrayList") {
            let groups_type = rest.starts_with("<String[]>");
            let after_generics = if groups_type {
                &rest["<String[]>".len()..]
            } else if let Some(stripped) = rest.strip_prefix("<String>") {
                stripped
            } else {
                rest
            };
            let after_generics = after_generics.trim();
            if let Some(args_text) = after_generics
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
            {
                if args_text.trim().is_empty() {
                    return if groups_type {
                        Val::GroupsList(Vec::new())
                    } else {
                        Val::StrList(Vec::new())
                    };
                }
                let arg = self.eval_expr(idx, args_text.trim(), env);
                return match (groups_type, arg) {
                    (true, Val::Groups(groups) | Val::GroupsList(groups)) => {
                        Val::GroupsList(groups)
                    }
                    (false, Val::Arr(items) | Val::StrList(items)) => Val::StrList(items),
                    (true, _) => Val::GroupsList(Vec::new()),
                    (false, _) => Val::StrList(Vec::new()),
                };
            }
        }
        if let Some(rest) = rest.strip_prefix("StringBuilder") {
            let after = rest.trim();
            if let Some(args_text) = after.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                let init = if args_text.trim().is_empty() {
                    String::new()
                } else {
                    val_str(&self.eval_expr(idx, args_text.trim(), env)).unwrap_or_default()
                };
                return Val::Sb(init);
            }
            return Val::Sb(String::new());
        }
        if let Some(rest) = rest.strip_prefix("Pattern") {
            let after = rest.trim();
            if let Some(args_text) = after
                .strip_prefix(".compile(")
                .and_then(|s| s.strip_suffix(')'))
            {
                let args = split_top_level(args_text, ',');
                if let Some(first) = args.first() {
                    if let Some(text) = val_str(&self.eval_expr(idx, first.trim(), env)) {
                        return Val::Pattern(text);
                    }
                }
            }
        }
        Val::Unknown
    }

    fn eval_postfix(&mut self, idx: usize, expr: &str, env: &mut Env) -> Val {
        let bytes = expr.as_bytes();
        let mut pos = 0usize;
        let mut base = Val::Unknown;
        let mut bare_ident: Option<String> = None;
        if pos < bytes.len() && bytes[pos] == b'"' {
            if let Some((text, next)) = parse_string_at(expr, pos) {
                base = Val::Str(text);
                pos = next;
            } else {
                return Val::Unknown;
            }
        } else if pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'-') {
            let start = pos;
            if bytes[pos] == b'-' {
                pos += 1;
            }
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            base = expr[start..pos]
                .parse::<i64>()
                .map(Val::Int)
                .unwrap_or(Val::Unknown);
        } else if pos < bytes.len() && is_ident_start(bytes[pos]) {
            let start = pos;
            pos += 1;
            while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                pos += 1;
            }
            let ident = &expr[start..pos];
            if ident == "this" {
                bare_ident = None;
            } else if let Some(value) = self.lookup_var_or_const(idx, ident, env) {
                base = value;
            } else if self.index.lookup(ident).is_some()
                || matches!(
                    ident,
                    "Pattern"
                        | "String"
                        | "Arrays"
                        | "Collections"
                        | "Locale"
                        | "XFileSharingProBasic"
                        | "YetiShareCore"
                        | "KernelVideoSharingComV2"
                        | "EvilangelCore"
                )
            {
                base = Val::Class(ident.to_string());
            } else {
                // Fully qualified class path: `jd.plugins.hoster.Foo.method()`.
                let mut path = ident.to_string();
                let mut cursor = pos;
                let mut consumed = pos;
                while cursor < bytes.len() && bytes[cursor] == b'.' {
                    let seg_start = cursor + 1;
                    if seg_start >= bytes.len() || !is_ident_start(bytes[seg_start]) {
                        break;
                    }
                    let mut seg_end = seg_start + 1;
                    while seg_end < bytes.len() && is_ident_byte(bytes[seg_end]) {
                        seg_end += 1;
                    }
                    let after = skip_ws(bytes, seg_end);
                    if bytes.get(after) == Some(&b'(') {
                        break;
                    }
                    path.push('.');
                    path.push_str(&expr[seg_start..seg_end]);
                    cursor = seg_end;
                    consumed = cursor;
                    if self.index.lookup(&path).is_some() {
                        break;
                    }
                }
                if consumed != pos {
                    let resolved = if self.index.lookup(&path).is_some() {
                        Some(path.clone())
                    } else {
                        path.rsplit('.')
                            .next()
                            .filter(|last| self.index.lookup(last).is_some())
                            .map(str::to_string)
                    };
                    if let Some(name) = resolved {
                        pos = consumed;
                        base = Val::Class(name);
                    } else {
                        bare_ident = Some(ident.to_string());
                    }
                } else {
                    bare_ident = Some(ident.to_string());
                }
            }
        } else {
            return Val::Unknown;
        }

        loop {
            // Skip whitespace between postfix pieces.
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            match bytes[pos] {
                b'(' => {
                    let Some(close) = matching_delim(expr, pos, b'(', b')') else {
                        return Val::Unknown;
                    };
                    let args_src = &expr[pos + 1..close];
                    let mut args = Vec::new();
                    for arg in split_top_level(args_src, ',') {
                        if arg.trim().is_empty() {
                            continue;
                        }
                        args.push(self.eval_expr(idx, arg.trim(), env));
                    }
                    let result = if let Some(name) = bare_ident.take() {
                        self.invoke_unqualified(idx, &name, &args)
                    } else {
                        Val::Unknown
                    };
                    base = result;
                    pos = close + 1;
                }
                b'.' => {
                    pos += 1;
                    let start = pos;
                    while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                        pos += 1;
                    }
                    let member = &expr[start..pos];
                    let ws = skip_ws(bytes, pos);
                    if bytes.get(ws) == Some(&b'(') {
                        let Some(close) = matching_delim(expr, ws, b'(', b')') else {
                            return Val::Unknown;
                        };
                        let args_src = &expr[ws + 1..close];
                        let mut args = Vec::new();
                        for arg in split_top_level(args_src, ',') {
                            if arg.trim().is_empty() {
                                continue;
                            }
                            args.push(self.eval_expr(idx, arg.trim(), env));
                        }
                        base = self.invoke_member(idx, base, member, &args);
                        pos = close + 1;
                    } else {
                        base = self.read_member(idx, base, member);
                    }
                }
                b'[' => {
                    let Some(close) = matching_delim(expr, pos, b'[', b']') else {
                        return Val::Unknown;
                    };
                    let index = val_int(&self.eval_expr(idx, &expr[pos + 1..close], env));
                    base = match base {
                        Val::Arr(items) | Val::StrList(items) => items
                            .get(index.max(0) as usize)
                            .cloned()
                            .map(Val::Str)
                            .unwrap_or(Val::Unknown),
                        Val::Groups(groups) | Val::GroupsList(groups) => groups
                            .get(index.max(0) as usize)
                            .cloned()
                            .map(Val::Arr)
                            .unwrap_or(Val::Unknown),
                        other => other,
                    };
                    pos = close + 1;
                }
                _ => break,
            }
        }
        // A bare identifier with no postfix.
        if let Some(name) = bare_ident {
            if let Some(value) = env.get(&name) {
                return value.clone();
            }
            if let Some(value) = self.class_constants(idx).get(&name) {
                return value.clone();
            }
            return Val::Unknown;
        }
        base
    }

    fn read_member(&mut self, idx: usize, base: Val, member: &str) -> Val {
        match (&base, member) {
            (Val::Class(name), member)
                if name == "Locale" && matches!(member, "ROOT" | "ENGLISH" | "US") =>
            {
                Val::Str(format!("Locale.{member}"))
            }
            (_, "length") => match base {
                Val::Arr(items) | Val::StrList(items) => Val::Int(items.len() as i64),
                Val::Groups(groups) | Val::GroupsList(groups) => Val::Int(groups.len() as i64),
                Val::Str(s) => Val::Int(s.len() as i64),
                _ => Val::Unknown,
            },
            (Val::Class(name), _) => {
                if let Some(class_idx) = self.index.lookup(name) {
                    if let Some(value) = self.class_constants(class_idx).get(member) {
                        return value.clone();
                    }
                }
                Val::Unknown
            }
            _ => {
                let _ = idx;
                Val::Unknown
            }
        }
    }

    fn invoke_unqualified(&mut self, idx: usize, name: &str, args: &[Val]) -> Val {
        if let Some(value) = self.call_global_builtin(idx, name, args) {
            return value;
        }
        if let Some(value) = self.call_method(idx, name, args) {
            return value;
        }
        if let Some(value) = builtin_static(&self.index.class(idx).class_name, name, args) {
            return value;
        }
        Val::Unknown
    }

    fn invoke_member(&mut self, idx: usize, base: Val, member: &str, args: &[Val]) -> Val {
        match base {
            Val::Class(name) => {
                if name == "Locale" && (member == "ROOT" || member == "ENGLISH" || member == "US") {
                    return Val::Str(format!("Locale.{member}"));
                }
                if name == "Pattern" && member == "quote" {
                    return args
                        .first()
                        .and_then(val_str)
                        .map(|text| Val::Str(regex_escape(&text)))
                        .unwrap_or(Val::Unknown);
                }
                if name == "Pattern" && member == "compile" {
                    return args
                        .first()
                        .and_then(val_str)
                        .map(Val::Pattern)
                        .unwrap_or(Val::Unknown);
                }
                if name == "String" && member == "format" {
                    return self.string_format(args);
                }
                if name == "Arrays" && (member == "asList" || member == "copyOf") {
                    return match args.first().cloned() {
                        Some(Val::Arr(items)) => Val::StrList(items),
                        Some(Val::Groups(groups)) => Val::GroupsList(groups),
                        Some(Val::StrList(items)) => Val::StrList(items),
                        Some(Val::GroupsList(groups)) => Val::GroupsList(groups),
                        _ => Val::Unknown,
                    };
                }
                if name == "Collections"
                    && (member == "singletonList" || member == "unmodifiableList")
                {
                    return match args.first().cloned() {
                        Some(Val::Arr(items)) => Val::GroupsList(vec![items]),
                        Some(Val::Str(s)) => Val::StrList(vec![s]),
                        Some(Val::StrList(items)) => Val::StrList(items),
                        Some(Val::GroupsList(groups)) => Val::GroupsList(groups),
                        _ => Val::Unknown,
                    };
                }
                if let Some(class_idx) = self.index.lookup(&name) {
                    if let Some(value) = self.call_method(class_idx, member, args) {
                        return value;
                    }
                }
                if let Some(value) = builtin_static_named(&name, member, args) {
                    return value;
                }
                Val::Unknown
            }
            Val::Pattern(pattern) if member == "pattern" => Val::Str(pattern),
            Val::Sb(buf) if member == "toString" => Val::Str(buf),
            Val::Str(text) | Val::Sb(text) if member == "toString" => Val::Str(text),
            Val::Str(text) | Val::Sb(text) if member == "substring" => {
                let start = args
                    .first()
                    .and_then(|arg| match arg {
                        Val::Int(i) => Some(*i),
                        _ => None,
                    })
                    .unwrap_or(0);
                let end = args
                    .get(1)
                    .and_then(|arg| match arg {
                        Val::Int(i) => Some(*i),
                        _ => None,
                    })
                    .unwrap_or(text.len() as i64);
                let chars: Vec<char> = text.chars().collect();
                let s = start.max(0).min(chars.len() as i64) as usize;
                let e = end.max(start).min(chars.len() as i64) as usize;
                Val::Str(chars[s..e].iter().collect())
            }
            Val::Str(text) | Val::Sb(text) if member == "length" => {
                Val::Int(text.chars().count() as i64)
            }
            Val::Str(text) | Val::Sb(text) if member == "trim" => Val::Str(text.trim().to_string()),
            Val::Str(text) | Val::Sb(text) if member == "replace" => {
                let a = args.first().and_then(val_str).unwrap_or_default();
                let b = args.get(1).and_then(val_str).unwrap_or_default();
                Val::Str(text.replace(&a, &b))
            }
            Val::Str(text) | Val::Sb(text) if member == "equals" => {
                let other = args.first().and_then(val_str);
                Val::Bool(other.as_deref() == Some(text.as_str()))
            }
            Val::Str(text) | Val::Sb(text) if member == "equalsIgnoreCase" => {
                let other = args.first().and_then(val_str);
                Val::Bool(
                    other
                        .as_deref()
                        .is_some_and(|o| o.eq_ignore_ascii_case(text.as_str())),
                )
            }
            Val::Str(text) | Val::Sb(text) if member == "contains" => {
                let other = args.first().and_then(val_str);
                Val::Bool(other.as_deref().is_some_and(|o| text.contains(o)))
            }
            Val::StrList(items) | Val::Arr(items) if member == "contains" => {
                let other = args.first().and_then(val_str);
                Val::Bool(other.is_some_and(|o| items.contains(&o)))
            }
            Val::StrList(items) if member == "toArray" => Val::Arr(items),
            Val::GroupsList(groups) if member == "toArray" => Val::Groups(groups),
            Val::Arr(items) if member == "toArray" => Val::Arr(items),
            Val::Groups(groups) if member == "toArray" => Val::Groups(groups),
            Val::StrList(items) if member == "keySet" => Val::StrList(items),
            Val::Arr(items) if member == "get" => args
                .first()
                .and_then(|arg| match arg {
                    Val::Int(i) => items.get((*i).max(0) as usize).cloned(),
                    _ => None,
                })
                .map(Val::Str)
                .unwrap_or(Val::Unknown),
            Val::StrList(items) if member == "get" => args
                .first()
                .and_then(|arg| match arg {
                    Val::Int(i) => items.get((*i).max(0) as usize).cloned(),
                    _ => None,
                })
                .map(Val::Str)
                .unwrap_or(Val::Unknown),
            Val::Groups(groups) | Val::GroupsList(groups) if member == "get" => args
                .first()
                .and_then(|arg| match arg {
                    Val::Int(i) => groups.get((*i).max(0) as usize).cloned(),
                    _ => None,
                })
                .map(Val::Arr)
                .unwrap_or(Val::Unknown),
            Val::StrList(items) | Val::Arr(items) if member == "size" || member == "length" => {
                Val::Int(items.len() as i64)
            }
            Val::GroupsList(groups) | Val::Groups(groups)
                if member == "size" || member == "length" =>
            {
                Val::Int(groups.len() as i64)
            }
            _ => {
                let _ = idx;
                Val::Unknown
            }
        }
    }

    fn string_format(&mut self, args: &[Val]) -> Val {
        // Optional leading Locale.ROOT argument is ignored.
        let mut iter = args.iter();
        let mut fmt = iter.next().and_then(val_str);
        if fmt.as_deref() == Some("Locale.ROOT") || fmt.as_deref() == Some("Locale.ENGLISH") {
            fmt = iter.next().and_then(val_str);
        }
        let Some(fmt) = fmt else {
            return Val::Unknown;
        };
        let values: Vec<String> = iter.filter_map(val_str).collect();
        let mut out = String::new();
        let mut value_index = 0usize;
        let mut chars = fmt.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '%' {
                match chars.peek().copied() {
                    Some('%') => {
                        chars.next();
                        out.push('%');
                    }
                    Some('s') => {
                        chars.next();
                        out.push_str(values.get(value_index).map(String::as_str).unwrap_or(""));
                        value_index += 1;
                    }
                    Some('d') => {
                        chars.next();
                        out.push_str(values.get(value_index).map(String::as_str).unwrap_or("1"));
                        value_index += 1;
                    }
                    _ => out.push(ch),
                }
            } else {
                out.push(ch);
            }
        }
        Val::Str(out)
    }
}

fn val_str(value: &Val) -> Option<String> {
    match value {
        Val::Str(s) | Val::Sb(s) | Val::Pattern(s) => Some(s.clone()),
        Val::Int(i) => Some(i.to_string()),
        _ => None,
    }
}

fn val_int(value: &Val) -> i64 {
    match value {
        Val::Int(i) => *i,
        Val::Str(s) | Val::Sb(s) => s.len() as i64,
        Val::Arr(items) | Val::StrList(items) => items.len() as i64,
        Val::Groups(items) | Val::GroupsList(items) => items.len() as i64,
        _ => 0,
    }
}

fn builtin_static_named(class_name: &str, method: &str, args: &[Val]) -> Option<Val> {
    if let Some(value) = family_static(class_name, method, args) {
        return Some(value);
    }
    if method == "buildHostsPatternPart" {
        return build_hosts_part(args);
    }
    None
}

fn build_hosts_part(args: &[Val]) -> Option<Val> {
    let domains = match args.first()? {
        Val::Arr(domains) => domains.clone(),
        _ => return None,
    };
    Some(Val::Str(format!(
        "(?:{})",
        domains
            .iter()
            .map(|d| regex_escape(d))
            .collect::<Vec<_>>()
            .join("|")
    )))
}

fn builtin_static(class_name: &str, name: &str, args: &[Val]) -> Option<Val> {
    let groups = match args.first()? {
        Val::Groups(groups) | Val::GroupsList(groups) => groups.clone(),
        _ => return None,
    };
    match (class_name, name) {
        ("XFileSharingProBasic", "buildAnnotationUrls") => Some(Val::Arr(
            groups
                .iter()
                .map(|domains| {
                    format!(
                        "https?://(?:www\\.)?{}(?::\\d+)?{XFS_PATH_PATTERN}",
                        hosts_part(domains)
                    )
                })
                .collect(),
        )),
        ("YetiShareCore", "buildAnnotationUrls") => Some(Val::Arr(
            groups
                .iter()
                .map(|domains| {
                    format!(
                        "https?://(?:www\\.)?{}{YETI_PATH_PATTERN}",
                        hosts_part(domains)
                    )
                })
                .collect(),
        )),
        ("EvilangelCore", "buildAnnotationUrls") => Some(Val::Arr(
            groups
                .iter()
                .map(|domains| {
                    format!(
                        "https?://(?:(?:www|members)\\.)?{}/((?:[a-z]{{2}}/)?(?:movie|video)/([A-Za-z0-9\\-_%]+)(?:/([A-Za-z0-9\\-_%]+))?/(\\d+)|movieaction/download/(\\d+)/(\\d+p)/mp4\\?codec=[^&]+)",
                        hosts_part(domains)
                    )
                })
                .collect(),
        )),
        ("KernelVideoSharingComV2", method) if method.starts_with("buildAnnotationUrls") => {
            let types = kvs_types_for(method)?;
            let path = kvs_path_pattern(&types);
            Some(Val::Arr(
                groups
                    .iter()
                    .map(|domains| {
                        format!("https?://(?:\\w+\\.)?{}{path}", hosts_part(domains))
                    })
                    .collect(),
            ))
        }
        _ => None,
    }
}

fn family_static(class_name: &str, method: &str, args: &[Val]) -> Option<Val> {
    match (class_name, method) {
        ("XFileSharingProBasic", "buildAnnotationUrls")
        | ("YetiShareCore", "buildAnnotationUrls")
        | ("EvilangelCore", "buildAnnotationUrls") => builtin_static(class_name, method, args),
        ("KernelVideoSharingComV2", m) if m.starts_with("buildAnnotationUrls") => {
            builtin_static(class_name, m, args)
        }
        ("XFileSharingProBasic", "getDefaultAnnotationPatternPart") => {
            Some(Val::Str(XFS_PATH_PATTERN.to_string()))
        }
        ("YetiShareCore", "getDefaultAnnotationPatternPart") => {
            Some(Val::Str(YETI_PATH_PATTERN.to_string()))
        }
        _ => None,
    }
}

fn hosts_part(domains: &[String]) -> String {
    format!(
        "(?:{})",
        domains
            .iter()
            .map(|d| regex_escape(d))
            .collect::<Vec<_>>()
            .join("|")
    )
}

/// Legacy `XFileSharingProBasic.getDefaultAnnotationPatternPart()` (contains negative lookahead).
pub(crate) const XFS_PATH_PATTERN: &str = r"/(d/[A-Za-z0-9]+|(d|e)/[a-z0-9]{12}|embed-[a-z0-9]{12}\.html|[a-z0-9]{12}(/(?:(?!\\r|\r|\\n|\n).)+(?:\.html)?)?)";
/// Legacy `YetiShareCore.getDefaultAnnotationPatternPart()` (contains negative lookahead).
pub(crate) const YETI_PATH_PATTERN: &str =
    r"/(?!folder|shared|account|upgrade|faq(?:$|/)|register)[A-Za-z0-9]+(?:/[^/<>]+)?";

const KVS_EMBED: &str = r"/embed/(\d+)/?";
const KVS_VIDEOS_FUID_SLUG: &str = r"/(?:[a-z]{2}/)?videos?/(\d+)/([\w\-]+)/?";
const KVS_VIDEO_FUID_SLUG: &str = r"/(?:[a-z]{2}/)?video/(\d+)/([\w\-]+)/?";
const KVS_VIDEOS_SLUG_FUID_AT_END: &str = r"/(?:[a-z]{2}/)?videos?/([\w\-]+)-(\d+)(?:/?|\.html)";
const KVS_VIDEOS_SLUG_NO_FUID: &str = r"/(?:[a-z]{2}/)?videos?/([\w\-]+)/?";
const KVS_VIDEO_SLUG_NO_FUID: &str = r"/(?:[a-z]{2}/)?video/([\w\-]+)/?";
const KVS_FUID_SLUG_NO_VIDEOS: &str = r"/(?:[a-z]{2}/)?(\d+)/([\w\-]+)/?";
const KVS_FUID_ONLY: &str = r"/(\d+)/?";
const KVS_SLUG_NO_FUID: &str = r"/(?:[a-z]{2}/)?([a-z0-9\-]+)/?";
const KVS_SLUG_FUID_AT_START: &str = r"/(?:[a-z]{2}/)?(\d+)-([a-z0-9\-]+)/?";
const KVS_SLUG_NO_FUID_HTML: &str = r"/(?:[a-z]{2}/)?([a-z0-9\-]+)\.html";

fn kvs_types_for(method: &str) -> Option<Vec<&'static str>> {
    Some(match method {
        "buildAnnotationUrlsAll" => vec![
            KVS_EMBED,
            KVS_VIDEOS_FUID_SLUG,
            KVS_VIDEO_FUID_SLUG,
            KVS_VIDEOS_SLUG_FUID_AT_END,
            KVS_VIDEOS_SLUG_NO_FUID,
            KVS_VIDEO_SLUG_NO_FUID,
            KVS_FUID_SLUG_NO_VIDEOS,
            KVS_FUID_ONLY,
            KVS_SLUG_NO_FUID,
            KVS_SLUG_FUID_AT_START,
            KVS_SLUG_NO_FUID_HTML,
        ],
        "buildAnnotationUrlsDefaultVideosPattern" => vec![
            KVS_EMBED,
            KVS_VIDEOS_FUID_SLUG,
            KVS_VIDEO_FUID_SLUG,
            KVS_VIDEOS_SLUG_NO_FUID,
        ],
        "buildAnnotationUrlsDefaultVideosPatternWithoutSlashVideos" => {
            vec![KVS_EMBED, KVS_FUID_SLUG_NO_VIDEOS]
        }
        "buildAnnotationUrlsDefaultVideosPatternWithoutFileID" => {
            vec![KVS_EMBED, KVS_VIDEOS_SLUG_NO_FUID]
        }
        "buildAnnotationUrlsDefaultNoVideosNoFUID" => vec![KVS_EMBED, KVS_SLUG_NO_FUID],
        "buildAnnotationUrlsDefaultVideosPatternOnlyNumbers" => vec![KVS_EMBED, KVS_FUID_ONLY],
        _ => return None,
    })
}

fn kvs_path_pattern(types: &[&str]) -> String {
    format!("(?:{})", types.join("|"))
}

struct RawField {
    type_word: String,
    is_array: bool,
    name: String,
    expr: String,
}

fn parse_class_constants(class: &SourceClass) -> BTreeMap<String, Val> {
    let clean = &class.clean;
    let bytes = clean.as_bytes();
    let mut raw_fields = Vec::new();
    let mut pos = 0usize;
    // Only scan class-level (brace depth 1) declarations.
    let mut depth = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(clean, pos),
            b'\'' => pos = skip_char(clean, pos),
            b'{' => {
                depth += 1;
                pos += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                pos += 1;
            }
            _ => {
                if depth == 1 && is_ident_start(bytes[pos]) {
                    let start = pos;
                    pos += 1;
                    while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                        pos += 1;
                    }
                    let type_word = &clean[start..pos];
                    let is_array = type_word == "String" && bytes.get(pos) == Some(&b'[');
                    if type_word == "String" || type_word == "Pattern" {
                        let mut cursor = pos;
                        if is_array {
                            if let Some(close) = matching_delim(clean, cursor, b'[', b']') {
                                cursor = close + 1;
                            }
                        }
                        cursor = skip_ws(bytes, cursor);
                        if cursor < bytes.len() && is_ident_start(bytes[cursor]) {
                            let name_start = cursor;
                            cursor += 1;
                            while cursor < bytes.len() && is_ident_byte(bytes[cursor]) {
                                cursor += 1;
                            }
                            let field_name = &clean[name_start..cursor];
                            cursor = skip_ws(bytes, cursor);
                            if bytes.get(cursor) == Some(&b'=') {
                                cursor += 1;
                                let Some(end) = statement_end(clean, cursor) else {
                                    pos = cursor;
                                    continue;
                                };
                                let expr = clean[cursor..end].trim();
                                raw_fields.push(RawField {
                                    type_word: type_word.to_string(),
                                    is_array,
                                    name: field_name.to_string(),
                                    expr: expr.to_string(),
                                });
                                pos = end;
                                continue;
                            }
                        }
                    }
                } else {
                    pos += 1;
                }
            }
        }
    }
    let mut values: BTreeMap<String, Val> = BTreeMap::new();
    for _ in 0..5 {
        let mut changed = false;
        for field in &raw_fields {
            if values.contains_key(&field.name) {
                continue;
            }
            if let Some(value) = eval_field_initializer(field, &values) {
                values.insert(field.name.clone(), value);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    values
}

fn eval_field_initializer(field: &RawField, values: &BTreeMap<String, Val>) -> Option<Val> {
    if field.type_word == "Pattern" {
        let rest = field.expr.strip_prefix("Pattern.compile(")?;
        let args = split_top_level(rest.trim_end_matches(')'), ',');
        let first = args.first()?;
        let text = eval_constant_expr(first.trim(), values)?;
        return Some(Val::Pattern(text));
    }
    if field.is_array {
        let items = parse_array_literal(&field.expr, values)?;
        return Some(Val::Arr(items));
    }
    eval_constant_expr(&field.expr, values).map(Val::Str)
}

fn eval_constant_expr(expr: &str, values: &BTreeMap<String, Val>) -> Option<String> {
    let expr = expr.trim();
    if expr.starts_with('(') && matching_delim(expr, 0, b'(', b')') == Some(expr.len() - 1) {
        return eval_constant_expr(&expr[1..expr.len() - 1], values);
    }
    let mut out = String::new();
    for part in split_top_level_plus(expr) {
        out.push_str(&eval_const_part(part.trim(), values)?);
    }
    Some(out)
}

fn eval_const_part(part: &str, values: &BTreeMap<String, Val>) -> Option<String> {
    let part = part.trim();
    if part.starts_with('"') {
        let (text, next) = parse_string_at(part, 0)?;
        if part[next..].trim().is_empty() {
            return Some(text);
        }
    }
    if let Some(rest) = part.strip_prefix("Pattern.quote(") {
        let inner = rest.trim_end_matches(')');
        let text = eval_constant_expr(inner, values)?;
        return Some(regex_escape(&text));
    }
    if let Some(before) = part.strip_suffix(".pattern()") {
        return eval_const_part(before, values);
    }
    if let Some(idx) = part.rfind(".substring(") {
        if part.ends_with(')') {
            let inner = &part[idx + ".substring(".len()..part.len() - 1];
            let text = eval_const_part(&part[..idx], values)?;
            let chars: Vec<char> = text.chars().collect();
            if let Some(comma) = inner.find(',') {
                let start: usize = inner[..comma].trim().parse().ok()?;
                let end: usize = inner[comma + 1..].trim().parse().ok()?;
                let start = start.min(chars.len());
                let end = end.min(chars.len());
                if start > end {
                    return None;
                }
                return Some(chars[start..end].iter().collect());
            }
            let start: usize = inner.trim().parse().ok()?;
            return Some(chars[start.min(chars.len())..].iter().collect());
        }
    }
    let key = part.rsplit('.').next().unwrap_or(part);
    match values.get(key) {
        Some(Val::Str(s)) | Some(Val::Sb(s)) | Some(Val::Pattern(s)) => Some(s.clone()),
        _ => None,
    }
}

fn parse_array_literal(expr: &str, constants: &BTreeMap<String, Val>) -> Option<Vec<String>> {
    let expr = expr.trim();
    let rest = if let Some(rest) = expr.strip_prefix("new String[]") {
        rest.trim()
    } else if let Some(rest) = expr.strip_prefix("new String[][]") {
        rest.trim()
    } else {
        expr
    };
    let open = rest.find('{')?;
    let close = matching_delim(rest, open, b'{', b'}')?;
    let inner = &rest[open + 1..close];
    let mut items = Vec::new();
    for entry in split_top_level(inner, ',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        items.push(eval_constant_expr(entry, constants)?);
    }
    Some(items)
}

/// Evaluate a Java annotation string-array initializer (`{ expr, ... }`) against class constants.
pub(crate) fn eval_annotation_string_array(clean: &str, value: &str) -> Option<Vec<String>> {
    let bytes = value.as_bytes();
    let open = bytes.iter().position(|b| !b.is_ascii_whitespace())?;
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let close = matching_delim(value, open, b'{', b'}')?;
    let source = SourceClass {
        kind: ClassKind::Helper,
        rel: String::new(),
        clean: clean.to_string(),
        class_name: String::new(),
        fqcn: String::new(),
        extends: None,
        is_abstract: false,
    };
    let constants = parse_class_constants(&source);
    let inner = &value[open + 1..close];
    let mut out = Vec::new();
    for entry in split_top_level(inner, ',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let text = eval_constant_expr(entry, &constants)?;
        out.push(text);
    }
    Some(out)
}

fn parse_class_methods(class: &SourceClass) -> Vec<MethodDef> {
    let clean = &class.clean;
    let bytes = clean.as_bytes();
    let mut methods = Vec::new();
    let mut depth = 0usize;
    let mut pos = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(clean, pos),
            b'\'' => pos = skip_char(clean, pos),
            b'{' => {
                depth += 1;
                pos += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                pos += 1;
            }
            c if depth == 1 && is_ident_start(c) => {
                let start = pos;
                pos += 1;
                while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                    pos += 1;
                }
                let name = &clean[start..pos];
                if matches!(
                    name,
                    "if" | "for" | "while" | "switch" | "catch" | "synchronized" | "new" | "return"
                ) {
                    continue;
                }
                let cursor = skip_ws(bytes, pos);
                if bytes.get(cursor) != Some(&b'(') {
                    continue;
                }
                let Some(close) = matching_delim(clean, cursor, b'(', b')') else {
                    continue;
                };
                let params_src = &clean[cursor + 1..close];
                let mut after = skip_ws(bytes, close + 1);
                if clean[after..].starts_with("throws") {
                    after += "throws".len();
                    // Skip exception list up to `{` or `;`.
                    while after < bytes.len() && bytes[after] != b'{' && bytes[after] != b';' {
                        if bytes[after] == b'"' {
                            after = skip_string(clean, after);
                        } else {
                            after += 1;
                        }
                    }
                    after = skip_ws(bytes, after);
                }
                if bytes.get(after) != Some(&b'{') {
                    continue;
                }
                let Some(body_close) = matching_delim(clean, after, b'{', b'}') else {
                    continue;
                };
                let params: Vec<String> = split_top_level(params_src, ',')
                    .into_iter()
                    .filter_map(|param| last_ident(param.trim()))
                    .collect();
                methods.push(MethodDef {
                    name: name.to_string(),
                    params,
                    body: clean[after + 1..body_close].to_string(),
                });
                pos = body_close + 1;
            }
            _ => pos += 1,
        }
    }
    methods
}

fn keyword(src: &str, kw: &str) -> Option<usize> {
    if !src.starts_with(kw) {
        return None;
    }
    let after = kw.len();
    if after < src.len() && is_ident_byte(src.as_bytes()[after]) {
        return None;
    }
    Some(after)
}

fn block_or_stmt(src: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = src.as_bytes();
    let pos = skip_ws(bytes, start);
    if bytes.get(pos) == Some(&b'{') {
        let close = matching_delim(src, pos, b'{', b'}')?;
        return Some((pos + 1, close));
    }
    let end = statement_end(src, pos)?;
    Some((pos, end))
}

fn statement_end(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut pos = start;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(src, pos),
            b'\'' => pos = skip_char(src, pos),
            b'(' => {
                paren += 1;
                pos += 1;
            }
            b')' => {
                paren -= 1;
                pos += 1;
            }
            b'[' => {
                bracket += 1;
                pos += 1;
            }
            b']' => {
                bracket -= 1;
                pos += 1;
            }
            b';' if paren == 0 && bracket == 0 => return Some(pos),
            b'{' if paren == 0 && bracket == 0 => {
                let close = matching_delim(src, pos, b'{', b'}')?;
                pos = close + 1;
            }
            _ => pos += 1,
        }
    }
    None
}

fn find_assignment(stmt: &str) -> Option<usize> {
    let bytes = stmt.as_bytes();
    let mut pos = 0usize;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(stmt, pos),
            b'\'' => pos = skip_char(stmt, pos),
            b'(' => {
                paren += 1;
                pos += 1;
            }
            b')' => {
                paren -= 1;
                pos += 1;
            }
            b'[' => {
                bracket += 1;
                pos += 1;
            }
            b']' => {
                bracket -= 1;
                pos += 1;
            }
            b'=' if paren == 0 && bracket == 0 => {
                let prev = if pos > 0 { bytes[pos - 1] } else { 0 };
                let next = bytes.get(pos + 1).copied().unwrap_or(0);
                if matches!(prev, b'=' | b'!' | b'<' | b'>' | b'+') || next == b'=' {
                    pos += 1;
                    continue;
                }
                return Some(pos);
            }
            _ => pos += 1,
        }
    }
    None
}

fn parse_call_statement(stmt: &str) -> Option<(String, String, &str)> {
    let dot = stmt.find('.')?;
    let receiver = stmt[..dot].trim().to_string();
    let rest = &stmt[dot + 1..];
    let open = rest.find('(')?;
    let method = rest[..open].trim().to_string();
    let close = matching_delim(rest, open, b'(', b')')?;
    if !rest[close + 1..].trim().is_empty() {
        return None;
    }
    Some((receiver, method, &rest[open + 1..close]))
}

fn last_ident(text: &str) -> Option<String> {
    let text = text.trim();
    let mut end = text.len();
    while end > 0 && !is_ident_byte(text.as_bytes()[end - 1]) {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let mut start = end;
    while start > 0 && is_ident_byte(text.as_bytes()[start - 1]) {
        start -= 1;
    }
    Some(text[start..end].to_string())
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

fn is_ident_byte(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn scan_top_level_indices(src: &str) -> Vec<(usize, u8)> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(src, pos),
            b'\'' => pos = skip_char(src, pos),
            b'(' => {
                paren += 1;
                pos += 1;
            }
            b')' => {
                paren -= 1;
                pos += 1;
            }
            b'[' => {
                bracket += 1;
                pos += 1;
            }
            b']' => {
                bracket -= 1;
                pos += 1;
            }
            b'{' => {
                brace += 1;
                pos += 1;
            }
            b'}' => {
                brace -= 1;
                pos += 1;
            }
            c if paren == 0 && bracket == 0 && brace == 0 => {
                out.push((pos, c));
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    out
}

fn split_top_level(src: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut last = 0usize;
    for (idx, ch) in scan_top_level_indices(src) {
        if ch == sep as u8 {
            parts.push(&src[last..idx]);
            last = idx + 1;
        }
    }
    parts.push(&src[last..]);
    parts
}

fn split_top_level_once<'a>(src: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    if sep.is_empty() {
        return None;
    }
    let bytes = src.as_bytes();
    for (idx, _) in scan_top_level_indices(src) {
        if src[idx..].starts_with(sep) {
            // Avoid matching `:` inside `::` or comparison prefixes when sep is single char.
            if sep.len() == 1 && bytes.get(idx + 1) == Some(&b':') {
                continue;
            }
            return Some((&src[..idx], &src[idx + sep.len()..]));
        }
    }
    None
}

fn find_top_level(src: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    for (idx, _) in scan_top_level_indices(src) {
        if src[idx..].starts_with(needle) {
            if needle == "?" && src[idx..].starts_with("?:") {
                continue;
            }
            return Some(idx);
        }
    }
    None
}

fn split_top_level_plus(src: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut last = 0usize;
    let bytes = src.as_bytes();
    for (idx, _) in scan_top_level_indices(src) {
        if bytes[idx] == b'+' {
            if idx + 1 < bytes.len() && bytes[idx + 1] == b'+' {
                continue;
            }
            if idx > 0 && bytes[idx - 1] == b'+' {
                continue;
            }
            parts.push(&src[last..idx]);
            last = idx + 1;
        }
    }
    parts.push(&src[last..]);
    parts
}
