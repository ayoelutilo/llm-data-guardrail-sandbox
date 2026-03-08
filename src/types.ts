import { z } from "zod";

export const scalarSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);

export const filterOperatorSchema = z.enum([
  "eq",
  "neq",
  "gt",
  "gte",
  "lt",
  "lte",
  "in",
  "contains",
  "startsWith",
  "endsWith"
]);

export const filterSchema = z.object({
  field: z.string().min(1).max(128),
  operator: filterOperatorSchema,
  value: z.union([scalarSchema, z.array(scalarSchema).max(100)])
});

export const policySchema = z
  .object({
    name: z.string().min(1),
    version: z.string().default("1.0"),
    allowTables: z.array(z.string().min(1)).nonempty(),
    allowColumns: z.record(z.array(z.string().min(1)).nonempty()),
    allowFilterFields: z.record(z.array(z.string().min(1))).default({}),
    maxRowLimit: z.number().int().positive().max(100_000).default(1000),
    defaultRowLimit: z.number().int().positive().max(100_000).default(100),
    requireFilters: z.boolean().default(false)
  })
  .superRefine((policy, ctx) => {
    for (const table of policy.allowTables) {
      if (!policy.allowColumns[table]) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `allowColumns must contain table \"${table}\"`
        });
      }
    }

    if (policy.defaultRowLimit > policy.maxRowLimit) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "defaultRowLimit must be <= maxRowLimit"
      });
    }
  });

export type GuardrailFilter = z.infer<typeof filterSchema>;
export type GuardrailPolicy = z.infer<typeof policySchema>;

export interface QueryRequest {
  table: string;
  columns?: string[];
  filters?: GuardrailFilter[];
  rowLimit?: number;
}

export interface SanitizedQuery {
  table: string;
  columns: string[];
  filters: GuardrailFilter[];
  rowLimit: number;
}

export type AuditDecision = "allowed" | "blocked";

export interface AuditEvent {
  timestamp: string;
  policyName: string;
  decision: AuditDecision;
  reason: string;
  details: Record<string, unknown>;
}

export type AuditSink = (event: AuditEvent) => void;

// Refinement.

// Refinement.
