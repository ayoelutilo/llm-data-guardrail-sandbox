# llm-data-guardrail-sandbox

TypeScript library for enforcing policy guardrails around LLM-generated data queries.

## Features
- Runtime-validated policy schema.
- Table/column/filter allowlist checks.
- Filter sanitization for risky statement/comment fragments.
- Bounded row limits.
- Structured audit events.
- Adapter interface for pluggable execution backends.

## Security Model

- Guardrails enforce identifier allowlists, filter field policy, and bounded limits before execution.
- Filter values are sanitized for high-risk statement/comment fragments.
- Adapters are required to execute with parameterized query APIs; string interpolation is out of contract.

## Install

```bash
npm install
```

## Test

```bash
npm test
```

## Build

```bash
npm run build
```

## Usage

```ts
import { DataGuardrail } from "llm-data-guardrail-sandbox";

const policy = {
  name: "analytics-policy",
  allowTables: ["customers"],
  allowColumns: { customers: ["id", "email", "status"] },
  allowFilterFields: { customers: ["id", "email", "status"] },
  maxRowLimit: 500,
  defaultRowLimit: 100,
  requireFilters: true
};

const adapter = {
  async execute(query) {
    // Query is normalized/sanitized and policy-checked.
    return [{ query }];
  }
};

const guardrail = new DataGuardrail(policy, adapter, {
  auditSink: (event) =>
    console.log({ decision: event.decision, reason: event.reason, policy: event.policy })
});

await guardrail.execute({
  table: "customers",
  columns: ["id", "email"],
  filters: [{ field: "status", operator: "eq", value: "active" }],
  rowLimit: 2000
});
```

`rowLimit` in this example will be clamped to `500`.

- Changelog: minor updates.

- Changelog: minor updates.

- Changelog: minor updates.
