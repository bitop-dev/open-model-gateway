//! A job mutation must check the current claim in its SQL or use the
//! transaction that holds that claim. The inventory pins the remaining
//! statements, including helpers whose fence is established by their callers.
use std::sync::LazyLock;

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use regex::Regex;
use syn::{
    Expr, ExprMethodCall, LitStr, Pat, Stmt, Token, ext::IdentExt, parse::Parser,
    punctuated::Punctuated, visit::Visit,
};

use super::{
    snapshot_diff,
    tree::{self, Scope},
};

const INVENTORY: &str = include_str!("batch_fence_inventory.txt");

static JOB_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("(?i)async_jobs|batch_lines|batch_segments|batch_route_waits").unwrap()
});
static SQL_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)/\*|--[^\r\n]*|[eE]'(?:\\.|''|[^'\\])*'|'(?:''|[^'])*'|"(?:""|[^"])*"|\$(?:[a-zA-Z_][a-zA-Z_0-9]*)?\$|\$[0-9]+|[a-zA-Z_][a-zA-Z_0-9$]*|[^\s]"#)
        .unwrap()
});
static BLOCK_DELIMITER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/\*|\*/").unwrap());
static DOLLAR_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$(?:[a-zA-Z_][a-zA-Z_0-9]*)?\$").unwrap());
static SQL_WHITESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"'(?:''|[^'])*'|"(?:""|[^"])*"|\s+"#).unwrap());

fn normalize(sql: &str) -> String {
    SQL_WHITESPACE
        .replace_all(sql.trim(), |capture: &regex::Captures<'_>| {
            let part = &capture[0];
            if part.starts_with(['\'', '"']) {
                part.to_owned()
            } else {
                " ".to_owned()
            }
        })
        .into_owned()
}

fn block_comment_end(rest: &str) -> usize {
    let mut depth = 1;
    for delimiter in BLOCK_DELIMITER.find_iter(rest) {
        if delimiter.as_str() == "/*" {
            depth += 1;
        } else {
            depth -= 1;
            if depth == 0 {
                return delimiter.end();
            }
        }
    }
    rest.len()
}

struct Sql {
    tokens: Vec<String>,
    complex: bool,
    body_write: bool,
}

impl Sql {
    fn parse(mut text: &str) -> Self {
        let mut sql = Self {
            tokens: Vec::new(),
            complex: text.contains("/*") || DOLLAR_TAG.is_match(text),
            body_write: false,
        };
        while let Some(found) = SQL_TOKEN.find(text) {
            let token = found.as_str();
            text = &text[found.end()..];
            if token == "/*" {
                text = &text[block_comment_end(text)..];
            } else if token.starts_with('$') && token.ends_with('$') && token.len() > 1 {
                let end = text.find(token).unwrap_or(text.len());
                let body = &text[..end];
                // DO and function bodies can contain writes even though they
                // are quoted in the surrounding SQL statement.
                sql.body_write |= JOB_TABLE.is_match(body) && Self::parse(body).writes_jobs();
                text = text.get(end + token.len()..).unwrap_or_default();
                sql.tokens.push(token.to_owned());
            } else if !token.starts_with("--") {
                sql.tokens.push(token.to_ascii_lowercase());
            }
        }
        sql
    }

    fn writes_jobs(&self) -> bool {
        self.body_write || mutates_jobs(&self.tokens)
    }
}

fn strip_word<'a>(tokens: &'a [String], word: &str) -> Option<&'a [String]> {
    let (first, rest) = tokens.split_first()?;
    (first == word).then_some(rest)
}

fn table_name(tokens: &[String]) -> Option<(&str, &[String])> {
    let tokens = strip_word(tokens, "only").unwrap_or(tokens);
    let parenthesized = strip_word(tokens, "(");
    let (mut table, mut rest) = parenthesized.unwrap_or(tokens).split_first()?;
    while let Some(qualified) = strip_word(rest, ".") {
        (table, rest) = qualified.split_first()?;
    }
    if parenthesized.is_some() {
        rest = strip_word(rest, ")")?;
    }
    Some((
        table.trim_matches('"'),
        strip_word(rest, "*").unwrap_or(rest),
    ))
}

fn job_table(table: &str) -> bool {
    matches!(
        table,
        "async_jobs" | "batch_lines" | "batch_segments" | "batch_route_waits"
    )
}

fn truncates_jobs(tokens: &[String]) -> bool {
    let mut tables = strip_word(tokens, "table").unwrap_or(tokens);
    while let Some((table, rest)) = table_name(tables) {
        if job_table(table) {
            return true;
        }
        let Some(next) = strip_word(rest, ",") else {
            break;
        };
        tables = next;
    }
    false
}

fn mutates_jobs(sql: &[String]) -> bool {
    sql.iter().enumerate().any(|(i, verb)| {
        let rest = &sql[i + 1..];
        let target = match verb.as_str() {
            "update" => Some(rest),
            "insert" => strip_word(rest, "into"),
            "delete" => strip_word(rest, "from"),
            "merge" => Some(strip_word(rest, "into").unwrap_or(rest)),
            "truncate" => return truncates_jobs(rest),
            _ => None,
        };
        target
            .and_then(table_name)
            .is_some_and(|(table, _)| job_table(table))
    })
}

/// The supported WHERE form starts with mandatory equalities. Nested terms
/// may contain OR, but a top-level OR can make the equalities optional.
fn where_requires(sql: &[String], equalities: &[&str]) -> bool {
    let mut depth = 0;
    let mut top_level = sql.iter().filter(|token| match token.as_str() {
        "(" => {
            depth += 1;
            false
        }
        ")" => {
            depth -= 1;
            false
        }
        _ => depth == 0,
    });
    if !top_level.any(|word| word == "where") {
        return false;
    }
    if !top_level.by_ref().take(equalities.len()).eq(equalities) {
        return false;
    }
    match top_level.next().map(String::as_str) {
        None | Some("returning") => true,
        Some("and") => !top_level
            .take_while(|word| *word != "returning")
            .any(|word| word == "or" || word == "{"),
        _ => false,
    }
}

fn direct_fence(sql: &Sql) -> bool {
    let [update, table, set, ..] = sql.tokens.as_slice() else {
        return false;
    };
    !sql.complex
        && update == "update"
        && table == "async_jobs"
        && set == "set"
        && !sql.tokens.iter().any(|word| word == ";" || word == "{")
        && where_requires(
            &sql.tokens,
            &[
                "id",
                "=",
                "$1",
                "and",
                "runner_id",
                "=",
                "$2",
                "and",
                "runner_epoch",
                "=",
                "$3",
            ],
        )
}

fn fenced_child(sql: &Sql) -> bool {
    if sql.complex {
        return false;
    }
    let sql = sql.tokens.as_slice();
    if sql
        .iter()
        .any(|word| matches!(word.as_str(), ";" | "{" | "union" | "intersect" | "except"))
    {
        return false;
    }
    match sql
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["update", "batch_lines", "set", ..] => where_requires(sql, &["job_id", "=", "$1"]),
        ["update", "batch_lines", "l", "set", ..] => {
            where_requires(sql, &["l", ".", "job_id", "=", "$1"])
        }
        [
            "insert",
            "into",
            "batch_lines" | "batch_segments",
            "(",
            "job_id",
            ",",
            ..,
        ] => child_insert_uses_job(&sql[5..]),
        _ => false,
    }
}

fn child_insert_uses_job(columns_and_source: &[String]) -> bool {
    let Some(end) = columns_and_source.iter().position(|word| word == ")") else {
        return false;
    };
    let source = &columns_and_source[end + 1..];
    let mut prefix = source.iter().map(String::as_str);
    let starts_with_job = matches!(
        (prefix.next(), prefix.next(), prefix.next(), prefix.next()),
        (Some("values"), Some("("), Some("$1"), Some(","))
            | (Some("select"), Some("$1"), Some(","), Some(_))
    );
    starts_with_job
        && !source.iter().any(|word| word == "update")
        && !source.windows(3).any(|words| words == [")", ",", "("])
}

fn awaited_method(expr: &Expr) -> Option<&ExprMethodCall> {
    let Expr::Try(expr) = expr else { return None };
    let Expr::Await(expr) = &*expr.expr else {
        return None;
    };
    let Expr::MethodCall(call) = &*expr.base else {
        return None;
    };
    Some(call)
}

fn is_fence_begin(expr: &Expr) -> bool {
    awaited_method(expr).is_some_and(|call| {
        call.method == "begin"
            && call.receiver.to_token_stream().to_string() == "self"
            && call.args.len() == 2
    })
}

fn guarded_query(call: &ExprMethodCall) -> Option<&LitStr> {
    if !matches!(call.method.to_string().as_str(), "execute" | "fetch_one")
        || call.args.len() != 1
        || call.args[0].to_token_stream().to_string() != "& mut * tx"
    {
        return None;
    }
    let mut expr = &*call.receiver;
    let mut first_bind = None;
    while let Expr::MethodCall(bind) = expr {
        if bind.method != "bind" || bind.args.len() != 1 {
            return None;
        }
        first_bind = bind.args.first();
        expr = &bind.receiver;
    }
    if first_bind?.to_token_stream().to_string() != "self . job" {
        return None;
    }
    let Expr::Call(query) = expr else { return None };
    let Expr::Path(path) = &*query.func else {
        return None;
    };
    let mut segments = path.path.segments.iter();
    if segments.next()?.ident != "sqlx"
        || !matches!(
            segments.next()?.ident.to_string().as_str(),
            "query" | "query_scalar"
        )
        || segments.next().is_some()
    {
        return None;
    }
    let Expr::Lit(arg) = query.args.first()? else {
        return None;
    };
    let syn::Lit::Str(sql) = &arg.lit else {
        return None;
    };
    fenced_child(&Sql::parse(&sql.value())).then_some(sql)
}

struct Writes<'a> {
    path: &'a str,
    scope: Scope,
    sites: Vec<String>,
    guarded: Vec<String>,
    holds_claim: bool,
}

impl Writes<'_> {
    fn site(&self, sql: &LitStr) -> String {
        format!(
            "{} | {} | {}",
            self.path,
            self.scope.path(),
            normalize(&sql.value())
        )
    }

    fn inventory_site(&mut self, sql: &LitStr) {
        let text = sql.value();
        if JOB_TABLE.is_match(&text) {
            let parsed = Sql::parse(&text);
            if parsed.writes_jobs() && !direct_fence(&parsed) {
                self.sites.push(self.site(sql));
            }
        }
    }
}

fn mentions_tx(tokens: impl ToTokens) -> bool {
    tree::flat(tokens.into_token_stream())
        .iter()
        .any(|token| matches!(token, TokenTree::Ident(ident) if ident.unraw() == "tx"))
}

fn binds_tx(pat: &Pat) -> bool {
    struct Bindings(bool);
    impl<'ast> Visit<'ast> for Bindings {
        fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
            self.0 |= pat.ident.unraw() == "tx";
            syn::visit::visit_pat_ident(self, pat);
        }
    }

    let mut bindings = Bindings(false);
    bindings.visit_pat(pat);
    bindings.0
}

fn macro_named(mac: &syn::Macro, name: &str) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|part| part.ident.unraw() == name)
}

fn string_argument(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(expr) => match &expr.lit {
            syn::Lit::Str(sql) => Some(sql.value()),
            _ => None,
        },
        Expr::Macro(expr) if macro_named(&expr.mac, "concat") => {
            concat_string(expr.mac.tokens.clone())
        }
        _ => None,
    }
}

fn macro_arguments(tokens: TokenStream) -> syn::Result<Punctuated<Expr, Token![,]>> {
    Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens)
}

fn concat_string(tokens: TokenStream) -> Option<String> {
    macro_arguments(tokens)
        .ok()?
        .iter()
        .map(string_argument)
        .collect()
}

impl Writes<'_> {
    fn starts_claim(&self, local: &syn::Local) -> bool {
        self.path == "jobs/fence.rs"
            && self
                .scope
                .path()
                .strip_prefix("impl BatchFence::")
                .is_some_and(|name| !name.contains("::"))
            && matches!(&local.pat, Pat::Ident(pat) if pat.ident.unraw() == "tx" && pat.subpat.is_none())
            && local
                .init
                .as_ref()
                .is_some_and(|init| is_fence_begin(&init.expr))
    }

    // A binding in a let-chain scopes over the rest of the chain and its body.
    fn visit_condition(&mut self, expr: &Expr, shadowed: &mut Option<bool>) {
        match expr {
            Expr::Binary(expr) if matches!(expr.op, syn::BinOp::And(_)) => {
                self.visit_condition(&expr.left, shadowed);
                self.visit_condition(&expr.right, shadowed);
            }
            Expr::Let(expr) if binds_tx(&expr.pat) => {
                self.visit_expr(&expr.expr);
                shadowed.get_or_insert(self.holds_claim);
                self.holds_claim = false;
            }
            _ => self.visit_expr(expr),
        }
    }

    fn visit_condition_body(&mut self, condition: &Expr, body: &syn::Block) {
        let mut shadowed = None;
        self.visit_condition(condition, &mut shadowed);
        self.visit_block(body);
        if let Some(outer) = shadowed {
            self.holds_claim = outer;
        }
    }

    fn without_claim(&mut self, visit: impl FnOnce(&mut Self)) {
        let outer = std::mem::replace(&mut self.holds_claim, false);
        visit(self);
        self.holds_claim = outer;
    }

    fn visit_opaque_tokens(&mut self, tokens: TokenStream) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        let mut remaining = tokens.as_slice();
        while let Some((first, rest)) = remaining.split_first() {
            remaining = rest;
            match first {
                TokenTree::Ident(ident) => {
                    self.visit_ident(ident);
                    if ident.unraw() == "concat"
                        && let [TokenTree::Punct(bang), TokenTree::Group(args), rest @ ..] = rest
                        && bang.as_char() == '!'
                        && let Some(sql) = concat_string(args.stream())
                    {
                        self.inventory_site(&LitStr::new(&sql, ident.span()));
                        remaining = rest;
                    }
                }
                TokenTree::Group(group) => self.visit_opaque_tokens(group.stream()),
                TokenTree::Literal(literal) => {
                    if let Ok(sql) = syn::parse_str::<LitStr>(&literal.to_string()) {
                        self.inventory_site(&sql);
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Writes<'_> {
    track_scope!();

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let mut shadowed = None;
        for statement in &block.stmts {
            self.visit_stmt(statement);
            if let Stmt::Local(local) = statement
                && binds_tx(&local.pat)
            {
                shadowed.get_or_insert(self.holds_claim);
                self.holds_claim = self.starts_claim(local);
            }
        }
        if let Some(outer) = shadowed {
            self.holds_claim = outer;
        }
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        self.without_claim(|scan| syn::visit::visit_item(scan, item));
    }

    fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
        self.visit_expr(&assign.right);
        self.visit_expr(&assign.left);
        if mentions_tx(&assign.left) {
            self.holds_claim = false;
        }
    }

    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.without_claim(|scan| syn::visit::visit_expr_closure(scan, closure));
        if !closure.inputs.iter().any(binds_tx) && mentions_tx(&closure.body) {
            self.holds_claim = false;
        }
    }

    fn visit_expr_async(&mut self, expr: &'ast syn::ExprAsync) {
        self.without_claim(|scan| syn::visit::visit_expr_async(scan, expr));
        if mentions_tx(&expr.block) {
            self.holds_claim = false;
        }
    }

    fn visit_expr_if(&mut self, expr: &'ast syn::ExprIf) {
        self.visit_condition_body(&expr.cond, &expr.then_branch);
        if let Some((_, otherwise)) = &expr.else_branch {
            self.visit_expr(otherwise);
        }
    }

    // On a back edge the original transaction may already have been
    // replaced. A loop body can establish its own claim on each iteration.
    fn visit_expr_loop(&mut self, expr: &'ast syn::ExprLoop) {
        self.holds_claim = false;
        syn::visit::visit_expr_loop(self, expr);
    }

    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        self.holds_claim = false;
        self.visit_condition_body(&expr.cond, &expr.body);
    }

    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.visit_expr(&expr.expr);
        self.holds_claim = false;
        self.visit_block(&expr.body);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if binds_tx(&arm.pat) {
            self.without_claim(|scan| syn::visit::visit_arm(scan, arm));
        } else {
            syn::visit::visit_arm(self, arm);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        syn::visit::visit_expr_method_call(self, call);
        if self.holds_claim
            && let Some(sql) = guarded_query(call)
        {
            self.guarded.push(self.site(sql));
        }
        if matches!(call.method.to_string().as_str(), "commit" | "rollback")
            && mentions_tx(&call.receiver)
        {
            self.holds_claim = false;
        }
    }

    // Inspect SQL literals even when the query receives a local variable,
    // macro expansion or format string instead of a literal argument.
    fn visit_lit_str(&mut self, sql: &'ast LitStr) {
        self.inventory_site(sql);
    }

    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let name = ident.unraw().to_string();
        if self.path.starts_with("jobs/")
            && (matches!(name.as_str(), "QueryBuilder" | "include_str")
                || name.starts_with("query_file"))
        {
            self.sites.push(format!(
                "{} | {} | {name} (SQL unavailable to the fence rule)",
                self.path,
                self.scope.path()
            ));
        }
    }

    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        syn::visit::visit_path(self, &mac.path);
        if macro_named(mac, "concat")
            && let Some(sql) = concat_string(mac.tokens.clone())
        {
            self.inventory_site(&LitStr::new(&sql, mac.path.segments[0].ident.span()));
        } else if let Ok(args) = macro_arguments(mac.tokens.clone()) {
            for arg in &args {
                self.visit_expr(arg);
            }
        } else {
            self.visit_opaque_tokens(mac.tokens.clone());
        }
    }
}

fn writes(path: &str, file: &syn::File) -> Vec<String> {
    let mut scan = Writes {
        path,
        scope: Scope::default(),
        sites: Vec::new(),
        guarded: Vec::new(),
        holds_claim: false,
    };
    scan.visit_file(file);
    for guarded in scan.guarded {
        let index = scan.sites.iter().position(|site| site == &guarded).unwrap();
        scan.sites.remove(index);
    }
    scan.sites
}

fn compare(sites: Vec<String>, inventory: &str) -> Vec<String> {
    let entries = inventory
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty());
    let pinned = entries
        .map(|line| {
            let (site, reason) = line
                .rsplit_once(" | ")
                .expect("inventory entry requires a reason");
            assert!(
                !reason.trim().is_empty(),
                "{site}: inventory entry requires a reason"
            );
            site
        })
        .collect::<Vec<_>>()
        .join("\n");
    snapshot_diff(sites, &pinned)
}

fn production_writes(load: impl Fn(&str) -> Vec<tree::Source>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    ["lib.rs", "main.rs"]
        .into_iter()
        .flat_map(load)
        .filter(|source| seen.insert(source.path.clone()))
        .flat_map(|source| writes(&source.path, &source.file))
        .collect()
}

#[cfg(test)]
mod tests;
