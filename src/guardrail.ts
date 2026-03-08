import { ZodError } from "zod";
import type { DataAdapter } from "./adapter.js";
import {
  filterOperatorSchema,
  policySchema,
  type AuditEvent,
  type AuditSink,
  type GuardrailFilter,
  type GuardrailPolicy,
  type QueryRequest,
  type SanitizedQuery
} from "./types.js";

const IDENTIFIER_REGEX = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const DANGEROUS_PATTERN = /(--|\/\*|\*\/|;|\\x00)/g;

export class PolicyViolationError extends Error {
  public readonly auditEvent: AuditEvent;

  public constructor(message: string, auditEvent: AuditEvent) {
    super(message);
    this.name = "PolicyViolationError";
    this.auditEvent = auditEvent;
  }
}

function normalizeIdentifier(identifier: string, label: string): string {
  const normalized = identifier.trim().replace(/[`"']/g, "").toLowerCase();
  if (!IDENTIFIER_REGEX.test(normalized)) {
    throw new Error(`${label} contains illegal characters: ${identifier}`);
  }

  return normalized;
}

function sanitizeString(value: string): string {
  return value.replace(DANGEROUS_PATTERN, " ").replace(/\s+/g, " ").trim();
}

function sanitizeFilterValue(value: GuardrailFilter["value"]): GuardrailFilter["value"] {
  if (typeof value === "string") {
    return sanitizeString(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => {
      if (typeof item === "string") {
        return sanitizeString(item);
      }

      return item;
    });
  }

  return value;
}

function clamp(limit: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, limit));
}

export interface GuardrailEvaluation {
  query: SanitizedQuery;
  event: AuditEvent;
}

export class DataGuardrail<TRecord extends Record<string, unknown> = Record<string, unknown>> {
  private readonly policy: GuardrailPolicy;

  private readonly adapter: DataAdapter<TRecord>;

  private readonly auditSink: AuditSink;

  private readonly tableSet: Set<string>;

  private readonly allowedColumnsByTable: Map<string, Set<string>>;

  private readonly allowedFilterFieldsByTable: Map<string, Set<string>>;

  public constructor(
    policyInput: unknown,
    adapter: DataAdapter<TRecord>,
    options: { auditSink?: AuditSink } = {}
  ) {
    try {
      this.policy = policySchema.parse(policyInput);
    } catch (error) {
      if (error instanceof ZodError) {
        throw new Error(`Invalid guardrail policy: ${error.issues.map((issue) => issue.message).join("; ")}`);
      }

      throw error;
    }

    this.adapter = adapter;
    this.auditSink = options.auditSink ?? (() => undefined);
    this.tableSet = new Set(this.policy.allowTables.map((table) => normalizeIdentifier(table, "table")));

    this.allowedColumnsByTable = new Map(
      Object.entries(this.policy.allowColumns).map(([table, columns]) => [
        normalizeIdentifier(table, "table"),
        new Set(columns.map((column) => normalizeIdentifier(column, "column")))
      ])
    );

    this.allowedFilterFieldsByTable = new Map(
      Object.entries(this.policy.allowFilterFields).map(([table, fields]) => [
        normalizeIdentifier(table, "table"),
        new Set(fields.map((field) => normalizeIdentifier(field, "filter")))
      ])
    );
  }

  public evaluate(request: QueryRequest): GuardrailEvaluation {
    try {
      const table = normalizeIdentifier(request.table, "table");

      if (!this.tableSet.has(table)) {
        return this.block(
          "table_not_allowlisted",
          `Table \"${request.table}\" is not in allowTables`,
          {
            table: request.table
          }
        );
      }

      const allowedColumns = this.allowedColumnsByTable.get(table);
      if (!allowedColumns) {
        return this.block(
          "table_config_missing",
          `No allowColumns entry exists for table \"${table}\"`,
          {
            table
          }
        );
      }

      const requestedColumns = request.columns && request.columns.length > 0 ? request.columns : Array.from(allowedColumns);
      const columns = requestedColumns.map((column) => normalizeIdentifier(column, "column"));

      for (const column of columns) {
        if (!allowedColumns.has(column)) {
          return this.block("column_not_allowlisted", `Column \"${column}\" is not allowed for table \"${table}\"`, {
            table,
            column
          });
        }
      }

      const requestedFilters = request.filters ?? [];
      if (this.policy.requireFilters && requestedFilters.length === 0) {
        return this.block("filters_required", "Policy requires at least one filter", { table });
      }

      const allowedFilterFields =
        this.allowedFilterFieldsByTable.get(table) ?? this.allowedColumnsByTable.get(table) ?? new Set<string>();
      const filters: GuardrailFilter[] = [];

      for (const filter of requestedFilters) {
        const normalizedField = normalizeIdentifier(filter.field, "filter field");
        if (!allowedFilterFields.has(normalizedField)) {
          return this.block(
            "filter_field_not_allowlisted",
            `Filter field \"${normalizedField}\" is not allowed for table \"${table}\"`,
            {
              table,
              field: normalizedField
            }
          );
        }

        const operator = filterOperatorSchema.parse(filter.operator);
        const value = sanitizeFilterValue(filter.value);

        if (operator === "in" && !Array.isArray(value)) {
          return this.block("invalid_filter_value", `Operator \"in\" requires an array value`, {
            table,
            field: normalizedField
          });
        }

        if (["contains", "startsWith", "endsWith"].includes(operator) && typeof value !== "string") {
          return this.block(
            "invalid_filter_value",
            `Operator \"${operator}\" requires a string value`,
            {
              table,
              field: normalizedField
            }
          );
        }

        filters.push({ field: normalizedField, operator, value });
      }

      const requestedLimit = Number.isFinite(request.rowLimit) ? (request.rowLimit as number) : this.policy.defaultRowLimit;
      const rowLimit = clamp(Math.floor(requestedLimit), 1, this.policy.maxRowLimit);

      const query: SanitizedQuery = {
        table,
        columns,
        filters,
        rowLimit
      };

      const event = this.audit("allowed", "query_accepted", {
        table,
        columnCount: columns.length,
        filterCount: filters.length,
        rowLimit
      });

      return { query, event };
    } catch (error) {
      if (error instanceof PolicyViolationError) {
        throw error;
      }

      if (error instanceof ZodError) {
        const event = this.audit("blocked", "invalid_filter_operator", {
          reason: error.issues.map((issue) => issue.message)
        });
        throw new PolicyViolationError("Blocked by policy: invalid filter operator", event);
      }

      const event = this.audit("blocked", "invalid_identifier", {
        reason: error instanceof Error ? error.message : "Unknown parsing error"
      });
      throw new PolicyViolationError("Blocked by policy: invalid identifier", event);
    }
  }

  public async execute(request: QueryRequest): Promise<TRecord[]> {
    const { query } = this.evaluate(request);
    return this.adapter.execute(query);
  }

  private audit(decision: AuditEvent["decision"], reason: string, details: Record<string, unknown>): AuditEvent {
    const event: AuditEvent = {
      timestamp: new Date().toISOString(),
      policyName: this.policy.name,
      decision,
      reason,
      details
    };

    this.auditSink(event);
    return event;
  }

  private block(reason: string, message: string, details: Record<string, unknown>): never {
    const event = this.audit("blocked", reason, details);
    throw new PolicyViolationError(`Blocked by policy: ${message}`, event);
  }
}

// Refinement.

// Refinement.
