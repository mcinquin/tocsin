import type { NotificationThreshold } from "@/lib/db/schema/app";

/** Facts a notification threshold is evaluated against. */
export interface ThresholdSubject {
  severity: string;
  priority: number;
}

const isP1OrP2 = (priority: number) => priority === 1 || priority === 2;

/**
 * Does a notification pass a user threshold?
 * - `all`: everything;
 * - `high`: severity high / critical, or priority P1 / P2;
 * - `priority`: P1 / P2 only.
 */
export function meetsThreshold(threshold: NotificationThreshold, subject: ThresholdSubject): boolean {
  switch (threshold) {
    case "all":
      return true;
    case "high":
      return subject.severity === "high" || subject.severity === "critical" || isP1OrP2(subject.priority);
    case "priority":
      return isP1OrP2(subject.priority);
    default:
      return false;
  }
}

/** Default preferences of a user without a `notification_preferences` row (mirrors the column defaults). */
export const DEFAULT_PREFERENCES = {
  inAppThreshold: "all",
  emailEnabled: false,
  emailMode: "daily",
  emailThreshold: "priority",
} as const satisfies {
  inAppThreshold: NotificationThreshold;
  emailEnabled: boolean;
  emailMode: "immediate" | "daily";
  emailThreshold: NotificationThreshold;
};
