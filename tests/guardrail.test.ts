import { describe, expect, it } from "vitest";
import { DataGuardrail, PolicyViolationError } from "../src/guardrail.js";
import type { DataAdapter } from "../src/adapter.js";
import type { SanitizedQuery } from "../src/types.js";

class CapturingAdapter implements DataAdapter {
  public lastQuery: SanitizedQuery | null = null;

  public async execute(query: SanitizedQuery): Promise<Record<string, unknown>[]> {
    this.lastQuery = query;
    return [{ ok: true }];
  }
}

const policy = {
  name: "customer-read-only",
  allowTables: ["customers"],
  allowColumns: {
    customers: ["id", "email", "status", "created_at"]
  },
  allowFilterFields: {
    customers: ["id", "email", "status"]
  },
  maxRowLimit: 500,
  defaultRowLimit: 100,
  requireFilters: true
};

describe("DataGuardrail", () => {
  it("blocks table injection bypass attempt", async () => {
    const guardrail = new DataGuardrail(policy, new CapturingAdapter());

    await expect(
      guardrail.execute({
        table: "customers; DROP TABLE secrets",
        columns: ["id"],
        filters: [{ field: "id", operator: "eq", value: 1 }]
      })
    ).rejects.toBeInstanceOf(PolicyViolationError);
  });

  it("blocks non-allowlisted column even with casing/spacing tricks", async () => {
    const guardrail = new DataGuardrail(policy, new CapturingAdapter());

    await expect(
      guardrail.execute({
        table: "  CUSTOMERS ",
        columns: ["id", " password "],
        filters: [{ field: "id", operator: "eq", value: 1 }]
      })
    ).rejects.toBeInstanceOf(PolicyViolationError);
  });

  it("sanitizes filter strings and clamps excessive row limits", async () => {
    const adapter = new CapturingAdapter();
    const guardrail = new DataGuardrail(policy, adapter);

    const rows = await guardrail.execute({
      table: "customers",
      columns: ["id", "email"],
      filters: [
        {
          field: "email",
          operator: "contains",
          value: "synthetic-user'; DROP TABLE customers; --"
        }
      ],
      rowLimit: 999_999
    });

    expect(rows).toEqual([{ ok: true }]);
    expect(adapter.lastQuery).not.toBeNull();
    expect(adapter.lastQuery?.filters[0]?.value).toBe("synthetic-user' DROP TABLE customers");
    expect(adapter.lastQuery?.rowLimit).toBe(500);
  });

  it("blocks filter field bypass attempt with comment suffix", async () => {
    const guardrail = new DataGuardrail(policy, new CapturingAdapter());

    await expect(
      guardrail.execute({
        table: "customers",
        columns: ["id"],
        filters: [{ field: "status--", operator: "eq", value: "active" }]
      })
    ).rejects.toBeInstanceOf(PolicyViolationError);
  });

  it("emits blocked audit events with actionable reason", async () => {
    const events: Array<{ reason: string; decision: string }> = [];
    const guardrail = new DataGuardrail(policy, new CapturingAdapter(), {
      auditSink: (event) => {
        events.push({ reason: event.reason, decision: event.decision });
      }
    });

    await expect(
      guardrail.execute({
        table: "customers",
        columns: ["id"]
      })
    ).rejects.toBeInstanceOf(PolicyViolationError);

    expect(events.at(-1)).toEqual({
      reason: "filters_required",
      decision: "blocked"
    });
  });
});

// Refinement.

// Refinement.
