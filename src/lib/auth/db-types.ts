import type { Database } from "@/lib/db/client";

/** A Drizzle transaction handle with the app schema. */
export type DbTransaction = Parameters<Parameters<Database["transaction"]>[0]>[0];

/** Either the database or an open transaction: data helpers accept both. */
export type DbExecutor = Database | DbTransaction;
