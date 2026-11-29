//! The gateway's one authorization exception (#843): a guardrail detector
//! call is admitted without the key's model restriction. The type system
//! confines it first: the exception is keyed on a `DetectorParent`, which
//! only the guardrails' model stage can make (a private constructor), and
//! `try_detect` and `try_judge` take one, so no other module can make a
//! detector call or write a parent of its own. This rule is the backstop for
//! what privacy cannot say:
//!
//! * `guardrail_parent` set to anything but `None` (a struct field written
//!   with another value, or assigned) only where a detector call is built:
//!   `inference/workload.rs` (`Engine::try_detect`, a workload call) and
//!   `inference/judge.rs` (`Engine::try_judge`, the LLM judge's chat call,
//!   #844); and only forwarded, never given a value of their own (a field
//!   written from a variable or a field of that name, `guardrail_parent` or
//!   `scope.guardrail_parent`), where the generation path carries it to its
//!   attempts: `inference/generation.rs` and `inference/attempt.rs`;
//! * a detector call (`try_detect`, `detect`, `try_judge`) made only by the
//!   guardrails' model stage (`inference/guardrails/model_stage.rs`) and
//!   `detect`'s own call in `inference/workload.rs`: these calls take the
//!   exception for whatever request and parent they are given;
//! * a model stage entered (by method or by path) only by the step it
//!   belongs to: the input stage
//!   (`model_stage`) by the guardrail step (`inference/guardrails.rs`), the
//!   output stage (`output_model_stage`) by the output check
//!   (`inference/output_check.rs`). A stage makes detector calls for the
//!   request and parent it is given, so another caller could make them for
//!   a request no rule judged; the calls' own helpers (`answers`, `ask`)
//!   are private to the model stage's module;
//! * the path `Purpose::Guardrail` only in `inference/repository.rs` (its
//!   definition, the guardrail candidate lookup and the restriction it
//!   leaves out) and `governance.rs` (admission deriving it from
//!   `guardrail_parent`).
//!
//! In production code, everywhere else: a request built from client input
//! can never take the exception, whatever the other checks say.
//!
//! Macro bodies are read as tokens: `Purpose :: Guardrail`, and
//! `guardrail_parent` followed by `:` or `=` and anything but `None`.
//! Identifiers are compared unraw (`r#guardrail_parent` is
//! `guardrail_parent`).
//!
//! Cannot see, and leaves to the type system: a parent changed through a
//! method or a reference (`replace`, `mem::replace`, `&mut`), which needs a
//! `DetectorParent` no other module can make; a detector call made by
//! another path to the method (`Engine::try_judge(&e, ..)`, a function
//! pointer, a macro's arguments), which needs one too. A stage's entry
//! point is seen by method, by path (called or taken as a function) and as
//! any identifier in a macro's tokens; nothing else confines it (its
//! arguments are types any `inference` module can make), so this rule is
//! its only check. Cannot see at all: a `Purpose`, or a stage, reached
//! through a re-export or an alias under another name.
use proc_macro2::TokenTree;
use syn::{ext::IdentExt as _, visit::Visit};

use super::tree::{Source, flat};

/// Where `guardrail_parent` may be set to a value other than `None`.
const PARENT_SET: &[&str] = &["inference/workload.rs", "inference/judge.rs"];
/// Where `guardrail_parent` may only be forwarded from a value of that name.
const PARENT_FORWARD: &[&str] = &["inference/generation.rs", "inference/attempt.rs"];
/// Where a detector call may be made.
const CALLS: &[&str] = &[
    "inference/guardrails/model_stage.rs",
    "inference/workload.rs",
];
/// The detector calls.
const CALL_NAMES: &[&str] = &["try_detect", "detect", "try_judge"];
/// Each model stage's entry point and where it may be entered.
const STAGES: &[(&str, &[&str])] = &[
    ("model_stage", &["inference/guardrails.rs"]),
    ("output_model_stage", &["inference/output_check.rs"]),
];
/// Where `Purpose::Guardrail` may be named.
const PURPOSE: &[&str] = &["inference/repository.rs", "governance.rs"];

#[derive(Default)]
struct Finder {
    parent_set: usize,
    /// Fields written from a value of the same name (forwarded).
    parent_forward: usize,
    /// Detector calls made.
    calls: usize,
    /// Model stages entered, by entry point.
    stages: Vec<&'static str>,
    purpose: usize,
}
fn is_none(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::Path(p) if p.path.get_ident().is_some_and(|i| i.unraw() == "None"))
}
fn is_parent(member: &syn::Member) -> bool {
    matches!(member, syn::Member::Named(id) if id.unraw() == "guardrail_parent")
}
/// `guardrail_parent` or `….guardrail_parent`: a value passed on, not made.
fn is_forwarded(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|i| i.unraw() == "guardrail_parent"),
        syn::Expr::Field(f) => is_parent(&f.member),
        _ => false,
    }
}
impl<'a> Visit<'a> for Finder {
    fn visit_field_value(&mut self, field: &'a syn::FieldValue) {
        if is_parent(&field.member) && !is_none(&field.expr) {
            if is_forwarded(&field.expr) {
                self.parent_forward += 1;
            } else {
                self.parent_set += 1;
            }
        }
        syn::visit::visit_field_value(self, field);
    }
    fn visit_expr_method_call(&mut self, call: &'a syn::ExprMethodCall) {
        if CALL_NAMES.iter().any(|n| call.method.unraw() == n) {
            self.calls += 1;
        }
        if let Some((name, _)) = STAGES.iter().find(|(n, _)| call.method.unraw() == n) {
            self.stages.push(name);
        }
        syn::visit::visit_expr_method_call(self, call);
    }
    // A stage named by its path: called (`Engine::output_model_stage(&e,
    // ..)`) or taken as a function (`let f = Engine::model_stage;`).
    fn visit_expr_path(&mut self, path: &'a syn::ExprPath) {
        if let Some(last) = path.path.segments.last()
            && let Some((name, _)) = STAGES.iter().find(|(n, _)| last.ident.unraw() == n)
        {
            self.stages.push(name);
        }
        syn::visit::visit_expr_path(self, path);
    }
    // A binding of that name is a value of its own (`let guardrail_parent =
    // Some(..)`, a parameter), except when it is taken out of a struct by
    // its field (`let Generation { guardrail_parent, .. } = call`).
    fn visit_field_pat(&mut self, field: &'a syn::FieldPat) {
        if is_parent(&field.member)
            && matches!(&*field.pat, syn::Pat::Ident(i) if i.ident.unraw() == "guardrail_parent")
        {
            return;
        }
        syn::visit::visit_field_pat(self, field);
    }
    fn visit_pat_ident(&mut self, pat: &'a syn::PatIdent) {
        if pat.ident.unraw() == "guardrail_parent" {
            self.parent_set += 1;
        }
        syn::visit::visit_pat_ident(self, pat);
    }
    fn visit_expr_assign(&mut self, assign: &'a syn::ExprAssign) {
        if let syn::Expr::Field(f) = &*assign.left
            && is_parent(&f.member)
        {
            self.parent_set += 1;
        }
        syn::visit::visit_expr_assign(self, assign);
    }
    fn visit_macro(&mut self, mac: &'a syn::Macro) {
        let tokens = flat(mac.tokens.clone());
        let ident = |t: Option<&TokenTree>, name: &str| matches!(t, Some(TokenTree::Ident(i)) if i.unraw() == name);
        let punct = |t: Option<&TokenTree>, c: char| matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c);
        for i in 0..tokens.len() {
            let at = |k: usize| tokens.get(i + k);
            if ident(at(0), "Purpose")
                && punct(at(1), ':')
                && punct(at(2), ':')
                && ident(at(3), "Guardrail")
            {
                self.purpose += 1;
            }
            // A stage named anywhere inside a macro (`e.stage(..)`,
            // `Engine::stage`, or a name a macro calls: `go!(e, stage)`).
            if let Some((name, _)) = STAGES.iter().find(|(n, _)| ident(at(0), n)) {
                self.stages.push(name);
            }
            if ident(at(0), "guardrail_parent") {
                // `guardrail_parent: value` or `.guardrail_parent = value`,
                // never the path `guardrail_parent::` nor `==`.
                let set = (punct(at(1), ':') && !punct(at(2), ':'))
                    || (punct(at(1), '=') && !punct(at(2), '='));
                if set && !ident(at(2), "None") {
                    self.parent_set += 1;
                }
            }
        }
        syn::visit::visit_macro(self, mac);
    }
    fn visit_path(&mut self, path: &'a syn::Path) {
        let names: Vec<String> = path
            .segments
            .iter()
            .map(|s| s.ident.unraw().to_string())
            .collect();
        if names
            .windows(2)
            .any(|w| w[0] == "Purpose" && w[1] == "Guardrail")
        {
            self.purpose += 1;
        }
        syn::visit::visit_path(self, path);
    }
}

/// The files outside the allowed ones that take the exception.
fn problems(sources: &[Source]) -> Vec<String> {
    let mut out = Vec::new();
    for s in sources {
        let mut f = Finder::default();
        f.visit_file(&s.file);
        let path = s.path.as_str();
        let set = f.parent_set > 0 && !PARENT_SET.contains(&path);
        let forwarded =
            f.parent_forward > 0 && !PARENT_SET.contains(&path) && !PARENT_FORWARD.contains(&path);
        if set || forwarded {
            out.push(format!("{}: sets guardrail_parent", s.path));
        }
        if f.calls > 0 && !CALLS.contains(&path) {
            out.push(format!("{}: makes a detector call", s.path));
        }
        let entered_elsewhere = f.stages.iter().any(|name| {
            STAGES
                .iter()
                .any(|(n, allowed)| n == name && !allowed.contains(&path))
        });
        if entered_elsewhere {
            out.push(format!("{}: enters a model stage", s.path));
        }
        if f.purpose > 0 && !PURPOSE.contains(&s.path.as_str()) {
            out.push(format!("{}: names Purpose::Guardrail", s.path));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::tree::{parse_fixture, production};
    use super::*;

    #[test]
    fn only_the_engine_s_detector_call_takes_the_exception() {
        let mut sources = production("lib.rs");
        sources.extend(production("main.rs"));
        let problems = problems(&sources);
        assert!(
            problems.is_empty(),
            "the detector call's exception is the engine's alone (#843): {problems:?}"
        );
        // Not vacuous: the allowed files do take it.
        let taken = |path: &str| {
            let s = sources.iter().find(|s| s.path == path).unwrap();
            let mut f = Finder::default();
            f.visit_file(&s.file);
            (f.parent_set, f.parent_forward, f.purpose)
        };
        for path in PARENT_SET {
            assert!(taken(path).0 > 0, "{path} is allowed and sets it");
        }
        for path in PARENT_FORWARD {
            assert!(taken(path).1 > 0, "{path} is allowed and forwards it");
        }
        assert!(taken("inference/repository.rs").2 > 0);
        assert!(taken("governance.rs").2 > 0);
        for (name, allowed) in STAGES {
            for path in *allowed {
                let s = sources.iter().find(|s| s.path == *path).unwrap();
                let mut f = Finder::default();
                f.visit_file(&s.file);
                assert!(
                    f.stages.contains(name),
                    "{path} is allowed and enters {name}"
                );
            }
        }
    }

    #[test]
    fn a_planted_exception_is_found() {
        for (path, code, expected) in [
            (
                "inference/mod.rs",
                "fn f(p: Option<uuid::Uuid>) { let _ = ExecutionStart { guardrail_parent: p, id }; }",
                "sets guardrail_parent",
            ),
            (
                "inference/workload_types.rs",
                "fn f(parent: Option<uuid::Uuid>) { let _ = Generation { guardrail_parent: parent }; }",
                "sets guardrail_parent",
            ),
            // Where it may only be forwarded, a value of its own is refused.
            (
                "inference/attempt.rs",
                "fn f(p: uuid::Uuid) { let _ = ExecutionStart { guardrail_parent: Some(p), id }; }",
                "sets guardrail_parent",
            ),
            (
                "inference/generation.rs",
                "fn f(s: S) { let _ = RequestScope { guardrail_parent: s.parent }; }",
                "sets guardrail_parent",
            ),
            // A binding of its own where it may only be forwarded.
            (
                "inference/generation.rs",
                "fn f(id: uuid::Uuid) { let guardrail_parent = Some(id); let _ = RequestScope { guardrail_parent }; }",
                "sets guardrail_parent",
            ),
            (
                "inference/attempt.rs",
                "fn f(guardrail_parent: Option<uuid::Uuid>) { let _ = ExecutionStart { guardrail_parent }; }",
                "sets guardrail_parent",
            ),
            // A detector call made anywhere but the model stage.
            (
                "protocols/chat_completions.rs",
                "async fn f(e: Engine) { let _ = e.try_judge(p, Uuid::now_v7(), request, deadline).await; }",
                "makes a detector call",
            ),
            (
                "jobs/runner/line.rs",
                "async fn f(e: Engine) { let _ = e.try_detect(p, parent, request, deadline).await; }",
                "makes a detector call",
            ),
            // A model stage entered anywhere but its own step.
            (
                "inference/output_hold.rs",
                "async fn f(e: Engine) { e.output_model_stage(policy, stage, judged, &mut d).await; }",
                "enters a model stage",
            ),
            (
                "inference/output_check.rs",
                "async fn f(e: Engine) { e.model_stage(p, policy, stage, text, &mut d).await; }",
                "enters a model stage",
            ),
            (
                "inference/guardrails.rs",
                "async fn f(e: Engine) { e.r#output_model_stage(policy, stage, judged, &mut d).await; }",
                "enters a model stage",
            ),
            (
                "jobs/runner/line.rs",
                "async fn f(e: Engine) { e.model_stage(p, policy, stage, text, &mut d).await; }",
                "enters a model stage",
            ),
            (
                "inference/output_hold.rs",
                "async fn f(e: Engine) { Engine::output_model_stage(&e, policy, stage, judged, &mut d).await; }",
                "enters a model stage",
            ),
            (
                "jobs/mod.rs",
                "async fn f(e: Engine) { crate::inference::Engine::r#model_stage(&e, p, policy, stage, text, &mut d).await; }",
                "enters a model stage",
            ),
            (
                "inference/attempt.rs",
                "fn f() { let enter = Engine::output_model_stage; }",
                "enters a model stage",
            ),
            (
                "inference/attempt.rs",
                "fn f() { stream! { e.output_model_stage(policy, stage, judged, &mut d).await; } }",
                "enters a model stage",
            ),
            (
                "jobs/mod.rs",
                "fn f() { tokio::select! { _ = Engine::model_stage(&e, p, policy, s, t, &mut d) => {} } }",
                "enters a model stage",
            ),
            (
                "inference/output_hold.rs",
                "macro_rules! go { ($e:expr, $m:ident) => { $e.$m(policy, stage, judged, &mut d) }; } fn f() { go!(e, output_model_stage); }",
                "enters a model stage",
            ),
            // Raw identifiers are the same names.
            (
                "jobs/mod.rs",
                "fn f(p: P) { let _ = ExecutionStart { r#guardrail_parent: Some(p), id }; }",
                "sets guardrail_parent",
            ),
            (
                "jobs/mod.rs",
                "fn f(mut s: ExecutionStart, p: P) { s.r#guardrail_parent = Some(p); }",
                "sets guardrail_parent",
            ),
            (
                "protocols/mod.rs",
                "async fn f(e: Engine) { let _ = e.r#try_judge(p, parent, request, deadline).await; }",
                "makes a detector call",
            ),
            (
                "protocols/mod.rs",
                "fn f() { lookup(crate::inference::repository::Purpose::r#Guardrail); }",
                "names Purpose::Guardrail",
            ),
            (
                "jobs/batch.rs",
                "fn f() { run!(ExecutionStart { r#guardrail_parent: Some(p) }); }",
                "sets guardrail_parent",
            ),
            // A forward outside the files that may forward.
            (
                "jobs/mod.rs",
                "fn f(s: S) { let _ = ExecutionStart { guardrail_parent: s.guardrail_parent }; }",
                "sets guardrail_parent",
            ),
            (
                "jobs/mod.rs",
                "fn f(mut s: ExecutionStart) { s.guardrail_parent = Some(x); }",
                "sets guardrail_parent",
            ),
            (
                "protocols/mod.rs",
                "fn f() { lookup(crate::inference::repository::Purpose::Guardrail); }",
                "names Purpose::Guardrail",
            ),
            (
                "jobs/mod.rs",
                "fn f() { let _ = format!(\"{}\", key_model_allowed(Purpose::Guardrail, \"$1\", \"$4\")); }",
                "names Purpose::Guardrail",
            ),
            (
                "jobs/batch.rs",
                "fn f() { run!(ExecutionStart { guardrail_parent: Some(p) }); }",
                "sets guardrail_parent",
            ),
        ] {
            assert_eq!(
                problems(&[parse_fixture(path, code)]),
                [format!("{path}: {expected}")],
                "{code}"
            );
        }
        // Taken out of a struct by its field is a forward.
        assert!(
            problems(&[parse_fixture(
                "inference/generation.rs",
                "fn f(call: Generation) { let Generation { guardrail_parent, .. } = call; let _ = RequestScope { guardrail_parent }; }"
            )])
            .is_empty()
        );
        // `None` is every other caller's value.
        assert!(
            problems(&[parse_fixture(
                "inference/mod.rs",
                "fn f() { let _ = ExecutionStart { guardrail_parent: None, id }; }"
            )])
            .is_empty()
        );
    }
}
