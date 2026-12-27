"use server";

import { revalidatePath } from "next/cache";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, actionOk, type ActionState } from "@/components/app-shell/action-state";
import { writeAudit } from "@/lib/auth/audit";
import { requireAdmin } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { enqueueJob } from "@/lib/jobs/enqueue";
import { logger } from "@/lib/logger";
import { RERUNNABLE_QUEUES } from "@/lib/queries/sync";
import type { QueueName } from "@/worker/jobs/types";

/** Enqueue a sync / maintenance job (global admin only; only whitelisted queues; audited). */
export async function rerunJobAction(rawQueue: string): Promise<ActionState> {
  const session = await requireAdmin();
  const t = await getTranslations("admin.sync.actions");
  const queue = z
    .string()
    .refine((q) => RERUNNABLE_QUEUES.has(q))
    .safeParse(rawQueue);
  if (!queue.success) return actionError(t("unknownJob"));
  try {
    await enqueueJob(queue.data as QueueName, {});
  } catch (error) {
    logger.warn({ err: String(error), queue: queue.data }, "Could not enqueue job from admin");
    return actionError(t("unreachable"));
  }
  await writeAudit(getDb(), {
    actorUserId: session.user.id,
    action: "sync.rerun",
    targetType: "queue",
    targetId: queue.data,
  });
  revalidatePath("/admin/sync");
  return actionOk(t("queued"));
}
