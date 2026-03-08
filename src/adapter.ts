import type { SanitizedQuery } from "./types.js";

/**
 * Adapter contract for query execution.
 *
 * Security requirement:
 * - Implementations must execute `SanitizedQuery` via parameterized APIs.
 * - Implementations must not construct SQL by concatenating query/filter strings.
 */
export interface DataAdapter<TRecord extends Record<string, unknown> = Record<string, unknown>> {
  execute(query: SanitizedQuery): Promise<TRecord[]>;
}

// Refinement.

// Refinement.
