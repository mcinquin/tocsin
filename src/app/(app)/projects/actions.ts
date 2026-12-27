"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { z } from "zod";
import { actionError, actionOk, type ActionState } from "@/components/app-shell/action-state";
import { firstIssueMessage } from "@/i18n/validation";
import { requireProjectRole, requireTeamRole } from "@/lib/auth/guards";
import { getDb } from "@/lib/db/client";
import { enqueueJob } from "@/lib/jobs/enqueue";
import { logger } from "@/lib/logger";
import { isOsvEcosystemCovered } from "@/lib/sync/osv-coverage";
import { TRIAGE_STATUSES } from "@/lib/queries/labels";
import {
  componentInputSchema,
  createComponent,
  createProject,
  deleteComponent,
  deleteProject,
  normalizeComponentInput,
  ProjectError,
  setProjectArchived,
  setProjectMute,
  setTriage,
  updateComponent,
} from "@/lib/queries/projects";
import { QUEUES } from "@/worker/jobs/types";

const uuid = z.uuid();
const vulnIdSchema = z.string().trim().min(1).max(200);

async function handleError(error: unknown): Promise<ActionState> {
  if (error instanceof ProjectError) return actionError((await getTranslations("errors.project"))(error.code));
  throw error;
}

/**
 * Enqueue matching for a component; returns a note for the user. An OS release the OSV sync does
 * not cover yet also triggers `osv.sync` (matching follows its ingestion).
 */
async function triggerMatching(
  componentIds: string[],
  component?: { kind: string; ecosystem?: string | null },
): Promise<string> {
  const t = await getTranslations("projectActions.matching");
  try {
    await enqueueJob(QUEUES.matchComponents, { componentIds });
    if (
      component?.kind === "os" &&
      component.ecosystem &&
      !(await isOsvEcosystemCovered(getDb(), component.ecosystem))
    ) {
      await enqueueJob(QUEUES.osvSync, {});
      return t("downloading");
    }
    return t("started");
  } catch (error) {
    logger.warn({ err: String(error) }, "Could not enqueue component matching");
    return t("deferred");
  }
}

function componentFromForm(formData: FormData) {
  const get = (key: string) => {
    const value = formData.get(key);
    return typeof value === "string" ? value : undefined;
  };
  return componentInputSchema.safeParse({
    kind: get("kind"),
    ecosystem: get("ecosystem"),
    name: get("name"),
    vendor: get("vendor"),
    product: get("product"),
    notes: get("notes"),
  });
}

/** Create a project in a team where the user is member or above. */
export async function createProjectAction(_prev: ActionState, formData: FormData): Promise<ActionState> {
  const parsed = z
    .object({
      teamId: z.string().min(1).max(100),
      name: z.string().trim().min(2, "projectNameTooShort").max(100, "projectNameTooLong"),
      description: z
        .string()
        .trim()
        .max(500, "descriptionTooLong")
        .optional()
        .transform((v) => v || null),
    })
    .safeParse({
      teamId: formData.get("teamId"),
      name: formData.get("name"),
      description: formData.get("description") ?? undefined,
    });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const { session } = await requireTeamRole(parsed.data.teamId, "member");
  let projectId: string;
  try {
    projectId = await createProject(getDb(), { ...parsed.data, userId: session.user.id });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath("/projects");
  redirect(`/projects/${projectId}`);
}

/** Archive or restore a project (team admin+). */
export async function setProjectArchivedAction(rawProjectId: string, archived: boolean): Promise<void> {
  const projectId = uuid.parse(rawProjectId);
  const { session } = await requireProjectRole(projectId, "admin");
  await setProjectArchived(getDb(), { projectId, archived, userId: session.user.id });
  revalidatePath("/projects");
  revalidatePath(`/projects/${projectId}`);
}

/** Delete a project (team admin+), after an explicit confirmation checkbox. */
export async function deleteProjectAction(
  rawProjectId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const projectId = uuid.parse(rawProjectId);
  const { session } = await requireProjectRole(projectId, "admin");
  if (formData.get("confirm") !== "on")
    return actionError((await getTranslations("errors.validation"))("confirmRequired"));
  try {
    await deleteProject(getDb(), { projectId, userId: session.user.id });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath("/projects");
  redirect("/projects");
}

/** Mute / unmute notifications of a project for the current user (viewer+). */
export async function setProjectMuteAction(rawProjectId: string, muted: boolean): Promise<void> {
  const projectId = uuid.parse(rawProjectId);
  const { session } = await requireProjectRole(projectId, "viewer");
  await setProjectMute(getDb(), { userId: session.user.id, projectId, muted });
  revalidatePath(`/projects/${projectId}`);
  revalidatePath("/projects");
  revalidatePath("/settings/notifications");
}

/** Add a component (member+) and trigger its matching. */
export async function createComponentAction(
  rawProjectId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const projectId = uuid.parse(rawProjectId);
  const { session } = await requireProjectRole(projectId, "member");
  const parsed = componentFromForm(formData);
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const component = normalizeComponentInput(parsed.data);
  let componentId: string;
  try {
    componentId = await createComponent(getDb(), { projectId, component, userId: session.user.id });
  } catch (error) {
    return handleError(error);
  }
  const note = await triggerMatching([componentId], component);
  revalidatePath(`/projects/${projectId}`);
  return actionOk(`${(await getTranslations("projectActions"))("componentAdded")} ${note}`);
}

/** Edit a component (member+); matching is re-run when its identity changed. */
export async function updateComponentAction(
  rawProjectId: string,
  rawComponentId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const projectId = uuid.parse(rawProjectId);
  const componentId = uuid.parse(rawComponentId);
  await requireProjectRole(projectId, "member");
  const parsed = componentFromForm(formData);
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  const component = normalizeComponentInput(parsed.data);
  try {
    await updateComponent(getDb(), { projectId, componentId, component });
  } catch (error) {
    return handleError(error);
  }
  const note = await triggerMatching([componentId], component);
  revalidatePath(`/projects/${projectId}`);
  return actionOk(`${(await getTranslations("projectActions"))("componentUpdated")} ${note}`);
}

/** Delete a component (member+, audited). */
export async function deleteComponentAction(rawProjectId: string, rawComponentId: string): Promise<ActionState> {
  const projectId = uuid.parse(rawProjectId);
  const componentId = uuid.parse(rawComponentId);
  const { session } = await requireProjectRole(projectId, "member");
  try {
    await deleteComponent(getDb(), { projectId, componentId, userId: session.user.id });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath(`/projects/${projectId}`);
  return actionOk((await getTranslations("projectActions"))("componentDeleted"));
}

/** Set the triage of a vulnerability for a project (member+, history + audit). */
export async function setTriageAction(
  rawProjectId: string,
  rawVulnId: string,
  _prev: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const projectId = uuid.parse(rawProjectId);
  const vulnId = vulnIdSchema.parse(rawVulnId);
  const { session } = await requireProjectRole(projectId, "member");
  const parsed = z
    .object({
      status: z.enum(TRIAGE_STATUSES, "invalidStatus"),
      note: z
        .string()
        .trim()
        .max(2000, "triageNoteTooLong")
        .optional()
        .transform((v) => v || null),
    })
    .safeParse({ status: formData.get("status"), note: formData.get("note") ?? undefined });
  if (!parsed.success) return actionError(await firstIssueMessage(parsed.error.issues));
  let isChanged: boolean;
  try {
    isChanged = await setTriage(getDb(), { projectId, vulnId, ...parsed.data, userId: session.user.id });
  } catch (error) {
    return handleError(error);
  }
  revalidatePath(`/projects/${projectId}`);
  revalidatePath(`/vulns/${vulnId}`);
  revalidatePath("/dashboard");
  return actionOk((await getTranslations("projectActions"))(isChanged ? "triageSaved" : "noChange"));
}
