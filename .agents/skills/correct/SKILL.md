---
name: correct
description: Turn a recurring agent mistake in the gateway repository into an enforceable invariant. Use when the same class of mistake survives normal editing or review.
---

# Correct recurring mistakes

Find two concrete examples of the same mistake in changes, tests, or operator corrections. Write down the invariant, the paths that can violate it, and the smallest representative violation. Choose the highest level of the inverse pyramid that can enforce it.

1. **Architecture and ownership.** Give the state one owner and put the invariant at its boundary. Keep authorization and database access in Rust, and route provider capabilities through the adapter and registry.
2. **Types.** Use Rust or TypeScript types and constructors to make invalid states unrepresentable. Validate untrusted input before constructing those values.
3. **Deterministic checks.** Extend the nearest existing check and make its failure name the remedy. Use `apps/gateway/src/source_rules/` for Rust source invariants, `apps/gateway/clippy.toml` for compiler lint configuration, `apps/web/src/lib/*.test.ts` for web invariants, `tests/structure.mjs` for structure rules, or `tests/supply-chain.test.mjs` and `tests/supply-chain/*.test.mjs` for supply-chain rules.
4. **Behavior and property tests.** Assert what callers can observe. Use Rust `proptest` for input or transition spaces, Vitest for dashboard behavior, Playwright for full browser flows, and PostgreSQL tests for database invariants.
5. **Docs and prose.** Keep judgment calls here. Update the [rule inventory](../../../docs/verification.md#agentsmd-rules-and-their-checks) with the enforcing check and its blind spots. Drop redundant prose rules once the invariant is mechanically enforced.

For every new check, plant a violation that represents the original mistake and run the check. Verify it fails for the intended reason, remove the violation and rerun. Keep a negative fixture when it can prove the detector in CI. Use the same check entry point locally and in CI. Report the invariant, enforcement level, and the observed red and green results.

Workflow inspired by [pstack's correct skill](https://github.com/cursor/plugins/blob/main/pstack/skills/correct/SKILL.md).
