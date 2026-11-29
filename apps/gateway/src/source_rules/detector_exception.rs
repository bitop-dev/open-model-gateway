//! The gateway's one authorization exception (#843): a guardrail detector
//! call is admitted without the key's model restriction. It is keyed on two
//! values, and only the engine's detector call may make them:
//!
//! * `guardrail_parent` set to anything but `None` (a struct field written
//!   with another value, or assigned) only where a detector call is built
//!   and carried to its executions: `inference/workload.rs`
//!   (`Engine::detect`, a workload call), `inference/judge.rs`
//!   (`Engine::judge`, the LLM judge's chat call, #844),
//!   `inference/generation.rs` (the generation path carrying it to its
//!   attempts) and `inference/attempt.rs` (the attempt's
//!   `ExecutionStart`);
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
//!
//! Cannot see: a value set through a function or macro defined in an allowed
//! file and called from another (the allowed files are reviewed for that);
//! a `Purpose` reached through a re-export under another name.
use proc_macro2::TokenTree;
use syn::visit::Visit;

use super::tree::{Source, flat};

/// Where `guardrail_parent` may be set to a value other than `None`.
const PARENT_SET: &[&str] = &[
    "inference/workload.rs",
    "inference/judge.rs",
    "inference/generation.rs",
    "inference/attempt.rs",
];
/// Where `Purpose::Guardrail` may be named.
const PURPOSE: &[&str] = &["inference/repository.rs", "governance.rs"];

#[derive(Default)]
struct Finder {
    parent_set: usize,
    purpose: usize,
}
fn is_none(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::Path(p) if p.path.is_ident("None"))
}
fn is_parent(member: &syn::Member) -> bool {
    matches!(member, syn::Member::Named(id) if id == "guardrail_parent")
}
impl<'a> Visit<'a> for Finder {
    fn visit_field_value(&mut self, field: &'a syn::FieldValue) {
        if is_parent(&field.member) && !is_none(&field.expr) {
            self.parent_set += 1;
        }
        syn::visit::visit_field_value(self, field);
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
        let ident =
            |t: Option<&TokenTree>, name: &str| matches!(t, Some(TokenTree::Ident(i)) if i == name);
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
        let names: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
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
        if f.parent_set > 0 && !PARENT_SET.contains(&s.path.as_str()) {
            out.push(format!("{}: sets guardrail_parent", s.path));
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
            (f.parent_set, f.purpose)
        };
        for path in PARENT_SET {
            assert!(taken(path).0 > 0, "{path} is allowed and sets it");
        }
        assert!(taken("inference/repository.rs").1 > 0);
        assert!(taken("governance.rs").1 > 0);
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
