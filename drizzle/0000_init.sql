CREATE EXTENSION IF NOT EXISTS pg_trgm;
--> statement-breakpoint
CREATE TABLE "account" (
	"id" text PRIMARY KEY NOT NULL,
	"account_id" text NOT NULL,
	"provider_id" text NOT NULL,
	"user_id" text NOT NULL,
	"access_token" text,
	"refresh_token" text,
	"id_token" text,
	"access_token_expires_at" timestamp,
	"refresh_token_expires_at" timestamp,
	"scope" text,
	"password" text,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp NOT NULL
);
--> statement-breakpoint
CREATE TABLE "invitation" (
	"id" text PRIMARY KEY NOT NULL,
	"organization_id" text NOT NULL,
	"email" text NOT NULL,
	"role" text,
	"status" text DEFAULT 'pending' NOT NULL,
	"expires_at" timestamp NOT NULL,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"inviter_id" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "member" (
	"id" text PRIMARY KEY NOT NULL,
	"organization_id" text NOT NULL,
	"user_id" text NOT NULL,
	"role" text DEFAULT 'member' NOT NULL,
	"created_at" timestamp NOT NULL,
	"source" text DEFAULT 'manual'
);
--> statement-breakpoint
CREATE TABLE "organization" (
	"id" text PRIMARY KEY NOT NULL,
	"name" text NOT NULL,
	"slug" text NOT NULL,
	"logo" text,
	"created_at" timestamp NOT NULL,
	"metadata" text,
	CONSTRAINT "organization_slug_unique" UNIQUE("slug")
);
--> statement-breakpoint
CREATE TABLE "rate_limit" (
	"id" text PRIMARY KEY NOT NULL,
	"key" text NOT NULL,
	"count" integer NOT NULL,
	"last_request" bigint NOT NULL,
	CONSTRAINT "rate_limit_key_unique" UNIQUE("key")
);
--> statement-breakpoint
CREATE TABLE "session" (
	"id" text PRIMARY KEY NOT NULL,
	"expires_at" timestamp NOT NULL,
	"token" text NOT NULL,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp NOT NULL,
	"ip_address" text,
	"user_agent" text,
	"user_id" text NOT NULL,
	"impersonated_by" text,
	"active_organization_id" text,
	CONSTRAINT "session_token_unique" UNIQUE("token")
);
--> statement-breakpoint
CREATE TABLE "user" (
	"id" text PRIMARY KEY NOT NULL,
	"name" text NOT NULL,
	"email" text NOT NULL,
	"email_verified" boolean DEFAULT false NOT NULL,
	"image" text,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL,
	"role" text,
	"banned" boolean DEFAULT false,
	"ban_reason" text,
	"ban_expires" timestamp,
	CONSTRAINT "user_email_unique" UNIQUE("email")
);
--> statement-breakpoint
CREATE TABLE "verification" (
	"id" text PRIMARY KEY NOT NULL,
	"identifier" text NOT NULL,
	"value" text NOT NULL,
	"expires_at" timestamp NOT NULL,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "affected_packages" (
	"id" serial PRIMARY KEY NOT NULL,
	"vuln_id" text NOT NULL,
	"source" text NOT NULL,
	"source_id" text NOT NULL,
	"ecosystem" text NOT NULL,
	"name" text NOT NULL,
	"purl" text,
	"ranges" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"versions" text[] DEFAULT '{}'::text[] NOT NULL,
	"vulnerable_range" text,
	"first_patched" text
);
--> statement-breakpoint
CREATE TABLE "affected_products" (
	"id" serial PRIMARY KEY NOT NULL,
	"vuln_id" text NOT NULL,
	"source" text NOT NULL,
	"source_id" text NOT NULL,
	"match_kind" text NOT NULL,
	"part" text,
	"vendor" text NOT NULL,
	"product" text NOT NULL,
	"cpe" text,
	"version_exact" text,
	"version_start_including" text,
	"version_start_excluding" text,
	"version_end_including" text,
	"version_end_excluding" text,
	"version_type" text,
	"status" text DEFAULT 'affected' NOT NULL
);
--> statement-breakpoint
CREATE TABLE "backfill_coverage" (
	"source" text NOT NULL,
	"period" text NOT NULL,
	"completed_at" timestamp with time zone DEFAULT now() NOT NULL,
	"item_count" integer DEFAULT 0 NOT NULL,
	CONSTRAINT "backfill_coverage_source_period_pk" PRIMARY KEY("source","period")
);
--> statement-breakpoint
CREATE TABLE "epss_history" (
	"cve_id" text NOT NULL,
	"score_date" date NOT NULL,
	"score" real NOT NULL,
	"percentile" real NOT NULL,
	CONSTRAINT "epss_history_cve_id_score_date_pk" PRIMARY KEY("cve_id","score_date")
);
--> statement-breakpoint
CREATE TABLE "epss_scores" (
	"cve_id" text PRIMARY KEY NOT NULL,
	"score" real NOT NULL,
	"percentile" real NOT NULL,
	"score_7d" real,
	"score_date" date NOT NULL,
	"model_version" text
);
--> statement-breakpoint
CREATE TABLE "kev_entries" (
	"cve_id" text PRIMARY KEY NOT NULL,
	"vendor" text,
	"product" text,
	"name" text,
	"description" text,
	"required_action" text,
	"notes" text,
	"date_added" date NOT NULL,
	"due_date" date,
	"ransomware" boolean DEFAULT false NOT NULL,
	"cwes" text[] DEFAULT '{}'::text[] NOT NULL
);
--> statement-breakpoint
CREATE TABLE "package_dictionary" (
	"ecosystem" text NOT NULL,
	"name" text NOT NULL,
	"vuln_count" integer DEFAULT 0 NOT NULL,
	CONSTRAINT "package_dictionary_ecosystem_name_pk" PRIMARY KEY("ecosystem","name")
);
--> statement-breakpoint
CREATE TABLE "product_dictionary" (
	"vendor" text NOT NULL,
	"product" text NOT NULL,
	"vuln_count" integer DEFAULT 0 NOT NULL,
	CONSTRAINT "product_dictionary_vendor_product_pk" PRIMARY KEY("vendor","product")
);
--> statement-breakpoint
CREATE TABLE "sync_runs" (
	"id" serial PRIMARY KEY NOT NULL,
	"source" text NOT NULL,
	"job" text NOT NULL,
	"started_at" timestamp with time zone DEFAULT now() NOT NULL,
	"finished_at" timestamp with time zone,
	"status" text DEFAULT 'running' NOT NULL,
	"items_processed" integer DEFAULT 0 NOT NULL,
	"error" text
);
--> statement-breakpoint
CREATE TABLE "sync_state" (
	"source" text PRIMARY KEY NOT NULL,
	"cursor" text,
	"last_run_at" timestamp with time zone,
	"last_success_at" timestamp with time zone,
	"status" text DEFAULT 'idle' NOT NULL,
	"last_error" text,
	"stats" jsonb DEFAULT '{}'::jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "vuln_aliases" (
	"alias" text PRIMARY KEY NOT NULL,
	"vuln_id" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "vuln_metrics" (
	"id" serial PRIMARY KEY NOT NULL,
	"vuln_id" text NOT NULL,
	"source" text NOT NULL,
	"source_id" text NOT NULL,
	"provider" text NOT NULL,
	"type" text NOT NULL,
	"version" text NOT NULL,
	"vector" text NOT NULL,
	"base_score" real NOT NULL,
	"severity" text
);
--> statement-breakpoint
CREATE TABLE "vuln_references" (
	"id" serial PRIMARY KEY NOT NULL,
	"vuln_id" text NOT NULL,
	"source" text NOT NULL,
	"source_id" text NOT NULL,
	"url" text NOT NULL,
	"tags" text[] DEFAULT '{}'::text[] NOT NULL
);
--> statement-breakpoint
CREATE TABLE "vuln_source_records" (
	"source" text NOT NULL,
	"source_id" text NOT NULL,
	"vuln_id" text NOT NULL,
	"modified_at" timestamp with time zone,
	"fetched_at" timestamp with time zone DEFAULT now() NOT NULL,
	"data" jsonb NOT NULL,
	CONSTRAINT "vuln_source_records_source_source_id_pk" PRIMARY KEY("source","source_id")
);
--> statement-breakpoint
CREATE TABLE "vulnerabilities" (
	"id" text PRIMARY KEY NOT NULL,
	"kind" text DEFAULT 'vulnerability' NOT NULL,
	"title" text,
	"description" text,
	"published_at" timestamp with time zone,
	"modified_at" timestamp with time zone,
	"withdrawn_at" timestamp with time zone,
	"rejected" boolean DEFAULT false NOT NULL,
	"nvd_status" text,
	"sources" text[] DEFAULT '{}'::text[] NOT NULL,
	"cvss_score" real,
	"cvss_version" text,
	"cvss_vector" text,
	"cvss_provider" text,
	"severity" text DEFAULT 'unknown' NOT NULL,
	"cwes" text[] DEFAULT '{}'::text[] NOT NULL,
	"is_kev" boolean DEFAULT false NOT NULL,
	"kev_added_at" date,
	"kev_due_at" date,
	"kev_ransomware" boolean DEFAULT false NOT NULL,
	"epss_score" real,
	"epss_percentile" real,
	"epss_delta_7d" real,
	"ssvc_exploitation" text,
	"ssvc_automatable" text,
	"ssvc_technical_impact" text,
	"has_exploit_ref" boolean DEFAULT false NOT NULL,
	"priority" smallint DEFAULT 4 NOT NULL,
	"priority_score" real DEFAULT 0 NOT NULL,
	"priority_reasons" text[] DEFAULT '{}'::text[] NOT NULL,
	"search" "tsvector" GENERATED ALWAYS AS (setweight(to_tsvector('simple', coalesce(id, '')), 'A') || setweight(to_tsvector('english', coalesce(title, '')), 'B') || setweight(to_tsvector('english', coalesce(description, '')), 'C')) STORED,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "account_invitations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"email" text NOT NULL,
	"token_hash" text NOT NULL,
	"organization_id" text,
	"role" text DEFAULT 'member' NOT NULL,
	"invited_by" text,
	"expires_at" timestamp with time zone NOT NULL,
	"used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "audit_log" (
	"id" serial PRIMARY KEY NOT NULL,
	"actor_user_id" text,
	"action" text NOT NULL,
	"target_type" text,
	"target_id" text,
	"meta" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "component_matches" (
	"component_id" uuid NOT NULL,
	"vuln_id" text NOT NULL,
	"status" text NOT NULL,
	"confidence" text NOT NULL,
	"matched_by" text NOT NULL,
	"fixed_version" text,
	"evidence" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"first_matched_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_evaluated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "component_matches_component_id_vuln_id_pk" PRIMARY KEY("component_id","vuln_id")
);
--> statement-breakpoint
CREATE TABLE "components" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"kind" text NOT NULL,
	"ecosystem" text,
	"name" text,
	"vendor" text,
	"product" text,
	"version" text,
	"purl" text,
	"notes" text,
	"created_by" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_matched_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "email_outbox" (
	"id" serial PRIMARY KEY NOT NULL,
	"dedupe_key" text NOT NULL,
	"user_id" text,
	"to" text NOT NULL,
	"subject" text NOT NULL,
	"text" text NOT NULL,
	"html" text,
	"status" text DEFAULT 'pending' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"next_attempt_at" timestamp with time zone DEFAULT now() NOT NULL,
	"sent_at" timestamp with time zone,
	"last_error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ldap_group_mappings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"group" text NOT NULL,
	"organization_id" text NOT NULL,
	"role" text DEFAULT 'member' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "notification_preferences" (
	"user_id" text PRIMARY KEY NOT NULL,
	"in_app_threshold" text DEFAULT 'all' NOT NULL,
	"email_enabled" boolean DEFAULT false NOT NULL,
	"email_mode" text DEFAULT 'daily' NOT NULL,
	"email_threshold" text DEFAULT 'priority' NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "notifications" (
	"id" serial PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"kind" text NOT NULL,
	"project_id" uuid,
	"component_id" uuid,
	"vuln_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"read_at" timestamp with time zone,
	"emailed_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "project_mutes" (
	"user_id" text NOT NULL,
	"project_id" uuid NOT NULL,
	CONSTRAINT "project_mutes_user_id_project_id_pk" PRIMARY KEY("user_id","project_id")
);
--> statement-breakpoint
CREATE TABLE "projects" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" text NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"created_by" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"archived_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "triage" (
	"project_id" uuid NOT NULL,
	"vuln_id" text NOT NULL,
	"status" text DEFAULT 'open' NOT NULL,
	"note" text,
	"updated_by" text,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "triage_project_id_vuln_id_pk" PRIMARY KEY("project_id","vuln_id")
);
--> statement-breakpoint
CREATE TABLE "triage_history" (
	"id" serial PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"vuln_id" text NOT NULL,
	"from_status" text,
	"to_status" text NOT NULL,
	"note" text,
	"changed_by" text,
	"changed_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "version_evaluation_cache" (
	"ecosystem" text NOT NULL,
	"name" text NOT NULL,
	"version" text NOT NULL,
	"provider" text NOT NULL,
	"vuln_ids" text[] DEFAULT '{}'::text[] NOT NULL,
	"evaluated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"stale" boolean DEFAULT false NOT NULL,
	CONSTRAINT "version_evaluation_cache_ecosystem_name_version_provider_pk" PRIMARY KEY("ecosystem","name","version","provider")
);
--> statement-breakpoint
ALTER TABLE "account" ADD CONSTRAINT "account_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "invitation" ADD CONSTRAINT "invitation_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "invitation" ADD CONSTRAINT "invitation_inviter_id_user_id_fk" FOREIGN KEY ("inviter_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "member" ADD CONSTRAINT "member_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "member" ADD CONSTRAINT "member_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "session" ADD CONSTRAINT "session_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "affected_packages" ADD CONSTRAINT "affected_packages_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "affected_products" ADD CONSTRAINT "affected_products_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "vuln_aliases" ADD CONSTRAINT "vuln_aliases_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "vuln_metrics" ADD CONSTRAINT "vuln_metrics_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "vuln_references" ADD CONSTRAINT "vuln_references_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "vuln_source_records" ADD CONSTRAINT "vuln_source_records_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "account_invitations" ADD CONSTRAINT "account_invitations_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "account_invitations" ADD CONSTRAINT "account_invitations_invited_by_user_id_fk" FOREIGN KEY ("invited_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_log" ADD CONSTRAINT "audit_log_actor_user_id_user_id_fk" FOREIGN KEY ("actor_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "component_matches" ADD CONSTRAINT "component_matches_component_id_components_id_fk" FOREIGN KEY ("component_id") REFERENCES "public"."components"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "component_matches" ADD CONSTRAINT "component_matches_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "components" ADD CONSTRAINT "components_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "components" ADD CONSTRAINT "components_created_by_user_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "email_outbox" ADD CONSTRAINT "email_outbox_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ldap_group_mappings" ADD CONSTRAINT "ldap_group_mappings_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notification_preferences" ADD CONSTRAINT "notification_preferences_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_component_id_components_id_fk" FOREIGN KEY ("component_id") REFERENCES "public"."components"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications" ADD CONSTRAINT "notifications_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "project_mutes" ADD CONSTRAINT "project_mutes_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project_mutes" ADD CONSTRAINT "project_mutes_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "projects" ADD CONSTRAINT "projects_organization_id_organization_id_fk" FOREIGN KEY ("organization_id") REFERENCES "public"."organization"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "projects" ADD CONSTRAINT "projects_created_by_user_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "triage" ADD CONSTRAINT "triage_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "triage" ADD CONSTRAINT "triage_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "triage" ADD CONSTRAINT "triage_updated_by_user_id_fk" FOREIGN KEY ("updated_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "triage_history" ADD CONSTRAINT "triage_history_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "triage_history" ADD CONSTRAINT "triage_history_vuln_id_vulnerabilities_id_fk" FOREIGN KEY ("vuln_id") REFERENCES "public"."vulnerabilities"("id") ON DELETE cascade ON UPDATE cascade;--> statement-breakpoint
ALTER TABLE "triage_history" ADD CONSTRAINT "triage_history_changed_by_user_id_fk" FOREIGN KEY ("changed_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "account_userId_idx" ON "account" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "invitation_organizationId_idx" ON "invitation" USING btree ("organization_id");--> statement-breakpoint
CREATE INDEX "invitation_email_idx" ON "invitation" USING btree ("email");--> statement-breakpoint
CREATE INDEX "member_organizationId_idx" ON "member" USING btree ("organization_id");--> statement-breakpoint
CREATE INDEX "member_userId_idx" ON "member" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "session_userId_idx" ON "session" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "verification_identifier_idx" ON "verification" USING btree ("identifier");--> statement-breakpoint
CREATE INDEX "affected_packages_pkg_idx" ON "affected_packages" USING btree ("ecosystem","name");--> statement-breakpoint
CREATE INDEX "affected_packages_vuln_idx" ON "affected_packages" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "affected_packages_source_idx" ON "affected_packages" USING btree ("source","source_id");--> statement-breakpoint
CREATE INDEX "affected_products_vp_idx" ON "affected_products" USING btree ("vendor","product");--> statement-breakpoint
CREATE INDEX "affected_products_product_idx" ON "affected_products" USING btree ("product");--> statement-breakpoint
CREATE INDEX "affected_products_vuln_idx" ON "affected_products" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "affected_products_source_idx" ON "affected_products" USING btree ("source","source_id");--> statement-breakpoint
CREATE INDEX "package_dictionary_trgm_idx" ON "package_dictionary" USING gin ("name" gin_trgm_ops);--> statement-breakpoint
CREATE INDEX "product_dictionary_trgm_idx" ON "product_dictionary" USING gin (("vendor" || ' ' || "product") gin_trgm_ops);--> statement-breakpoint
CREATE INDEX "sync_runs_source_idx" ON "sync_runs" USING btree ("source","started_at");--> statement-breakpoint
CREATE INDEX "vuln_aliases_vuln_idx" ON "vuln_aliases" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "vuln_metrics_vuln_idx" ON "vuln_metrics" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "vuln_metrics_source_idx" ON "vuln_metrics" USING btree ("source","source_id");--> statement-breakpoint
CREATE INDEX "vuln_references_vuln_idx" ON "vuln_references" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "vuln_references_source_idx" ON "vuln_references" USING btree ("source","source_id");--> statement-breakpoint
CREATE INDEX "vuln_source_records_vuln_idx" ON "vuln_source_records" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "vulns_published_idx" ON "vulnerabilities" USING btree ("published_at");--> statement-breakpoint
CREATE INDEX "vulns_modified_idx" ON "vulnerabilities" USING btree ("modified_at");--> statement-breakpoint
CREATE INDEX "vulns_priority_idx" ON "vulnerabilities" USING btree ("priority","priority_score");--> statement-breakpoint
CREATE INDEX "vulns_severity_published_idx" ON "vulnerabilities" USING btree ("severity","published_at");--> statement-breakpoint
CREATE INDEX "vulns_epss_idx" ON "vulnerabilities" USING btree ("epss_score");--> statement-breakpoint
CREATE INDEX "vulns_kev_idx" ON "vulnerabilities" USING btree ("kev_added_at") WHERE "vulnerabilities"."is_kev";--> statement-breakpoint
CREATE INDEX "vulns_kind_idx" ON "vulnerabilities" USING btree ("kind");--> statement-breakpoint
CREATE INDEX "vulns_search_idx" ON "vulnerabilities" USING gin ("search");--> statement-breakpoint
CREATE UNIQUE INDEX "account_invitations_token_idx" ON "account_invitations" USING btree ("token_hash");--> statement-breakpoint
CREATE INDEX "account_invitations_email_idx" ON "account_invitations" USING btree ("email");--> statement-breakpoint
CREATE INDEX "audit_log_created_idx" ON "audit_log" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "component_matches_vuln_idx" ON "component_matches" USING btree ("vuln_id");--> statement-breakpoint
CREATE INDEX "components_project_idx" ON "components" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "components_pkg_idx" ON "components" USING btree ("ecosystem","name");--> statement-breakpoint
CREATE INDEX "components_product_idx" ON "components" USING btree ("vendor","product");--> statement-breakpoint
CREATE UNIQUE INDEX "components_identity_idx" ON "components" USING btree ("project_id","kind",coalesce("ecosystem", ''),coalesce("name", ''),coalesce("vendor", ''),coalesce("product", ''),coalesce("version", ''));--> statement-breakpoint
CREATE UNIQUE INDEX "email_outbox_dedupe_idx" ON "email_outbox" USING btree ("dedupe_key");--> statement-breakpoint
CREATE INDEX "email_outbox_pending_idx" ON "email_outbox" USING btree ("status","next_attempt_at");--> statement-breakpoint
CREATE UNIQUE INDEX "ldap_group_mappings_unique" ON "ldap_group_mappings" USING btree ("group","organization_id");--> statement-breakpoint
CREATE UNIQUE INDEX "notifications_unique" ON "notifications" USING btree ("user_id","kind",coalesce("component_id"::text, ''),"vuln_id");--> statement-breakpoint
CREATE INDEX "notifications_user_idx" ON "notifications" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX "projects_org_idx" ON "projects" USING btree ("organization_id");--> statement-breakpoint
CREATE UNIQUE INDEX "projects_org_name_idx" ON "projects" USING btree ("organization_id","name");--> statement-breakpoint
CREATE INDEX "triage_history_idx" ON "triage_history" USING btree ("project_id","vuln_id");