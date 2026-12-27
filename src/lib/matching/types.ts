import type { Logger } from "@/lib/logger";

/**
 * A pair created by a vulnerability re-match (`matchVulnerabilities`): the vulnerability was
 * published or changed after the component was declared, so it is worth a notification.
 */
export interface MatchChange {
  componentId: string;
  projectId: string;
  vulnId: string;
}

export interface MatchOptions {
  /** Components per batch (one transaction per batch). Default 50: a distro release brings ~60 000 pairs. */
  batchSize?: number;
  logger?: Logger;
  /** Clock (tests). */
  now?: () => Date;
  /**
   * Called after each batch is committed with that batch's summary. Jobs create notifications here so
   * a later failure (and pg-boss retry) cannot lose the changes of batches already written.
   */
  onBatch?: (batch: MatchSummary) => Promise<void>;
}

export interface MatchSummary {
  /** Rows inserted or updated in `component_matches`. */
  upserted: number;
  /** Rows deleted (component renamed, vulnerability rejected / withdrawn or no longer citing it). */
  removed: number;
  /** New pairs to notify: vulnerability re-matches only, never fixed by the distribution. */
  changes: MatchChange[];
}
