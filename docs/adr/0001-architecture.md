# ADR 0001: Policy-First Guardrail Engine

- Status: Accepted
- Date: 2024-06-15

## Context
LLM-driven query generation can unintentionally or adversarially attempt policy bypass through identifier injection, unbounded reads, or disallowed predicates. We need a small library that is safe-by-default and embeddable in existing data adapters.

## Decision
Implement a policy-first guardrail engine with these components:

1. Runtime policy schema validation using `zod`.
2. Strict identifier normalization and allowlist enforcement for tables/columns/filter fields.
3. Filter value sanitization for high-risk SQL comment/statement fragments.
4. Row limit clamping to bounded maximums.
5. Structured audit events (`allowed`/`blocked`) emitted for every evaluation.
6. Adapter interface boundary where only sanitized queries can cross.
7. Adapter implementations must use parameterized execution and must not interpolate filter values into SQL strings.

## Consequences
- Positive:
  - Policy bypass attempts fail before reaching storage adapters.
  - Downstream systems can consume consistent audit metadata.
  - Integrators can swap adapters without weakening guardrails if they honor parameterized execution.
- Trade-offs:
  - Sanitization is conservative and may alter user text values.
  - Identifier strictness blocks unconventional naming conventions.

- Changelog: minor updates.

- Changelog: minor updates.
