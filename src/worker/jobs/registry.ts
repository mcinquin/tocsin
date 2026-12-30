import { cve5Jobs } from "@/worker/sources/cve5/jobs";
import { epssJobs } from "@/worker/sources/epss/jobs";
import { ghsaJobs } from "@/worker/sources/ghsa/jobs";
import { kevJobs } from "@/worker/sources/kev/jobs";
import { nvdJobs } from "@/worker/sources/nvd/jobs";
import { nvdSourceJobs } from "@/worker/sources/nvd/sources";
import { osvJobs } from "@/worker/sources/osv/jobs";
import { coreJobs } from "./core";
import { maintenanceJobs } from "./maintenance";
import { matchingJobs } from "./matching";
import { notifyJobs } from "./notify";
import type { JobDefinition } from "./types";

/** Jobs that download from external sources (not run when `SYNC_DISABLED` is set). */
export const sourceJobs: JobDefinition[] = [
  ...nvdJobs,
  ...nvdSourceJobs,
  ...cve5Jobs,
  ...kevJobs,
  ...epssJobs,
  ...ghsaJobs,
  ...osvJobs,
];

/** Every job the worker runs. Each module owns its own list; add new modules here. */
export const allJobs: JobDefinition[] = [
  ...coreJobs,
  ...sourceJobs,
  ...matchingJobs,
  ...notifyJobs,
  ...maintenanceJobs,
];
