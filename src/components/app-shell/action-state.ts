/** Result returned by Server Actions used with `useActionState` (see `ActionForm`). */
export type ActionState = {
  ok: boolean;
  message: string;
  /** Optional payload for the UI (e.g. an invitation link shown once). */
  data?: Record<string, string>;
} | null;

/** Successful action result. */
export function actionOk(message: string, data?: Record<string, string>): ActionState {
  return data ? { ok: true, message, data } : { ok: true, message };
}

/** Failed action result. */
export function actionError(message: string): ActionState {
  return { ok: false, message };
}
