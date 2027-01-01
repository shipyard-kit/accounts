-- Latest native Accounts business schema for absent/empty PostgreSQL only.
-- Generated from the isolated PostgreSQL 17 fixture; no business rows.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
--
-- PostgreSQL database dump
--


-- Dumped from database version 17.11 (Homebrew)
-- Dumped by pg_dump version 17.11 (Homebrew)

SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: public; Type: SCHEMA; Schema: -; Owner: -
--



--
-- Name: SCHEMA public; Type: COMMENT; Schema: -; Owner: -
--



--
-- Name: bump_version(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.bump_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    NEW.version := COALESCE(OLD.version, 0) + 1;
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: expire_account_monthly_usage_reset(uuid, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.expire_account_monthly_usage_reset(target uuid, dual_bucket boolean) RETURNS void
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM public.account_quota_states q
        WHERE q.account_uuid = target
          AND q.period_end <= now()
          AND EXISTS (
              SELECT 1
              FROM public.audit_logs a
              WHERE a.action = 'admin.monthly_usage.reset'
                AND a.details->>'target_uuid' = target::text
                AND (
                    CASE
                        WHEN a.action = 'admin.monthly_usage.reset'
                            THEN (a.details->'after'->>'period_start')::timestamptz
                    END
                ) = q.period_start
                AND (
                    CASE
                        WHEN a.action = 'admin.monthly_usage.reset'
                            THEN (a.details->'after'->>'period_end')::timestamptz
                    END
                ) = q.period_end
          )
    ) THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(target::text, 0));
    WITH bounds AS (
        SELECT
            date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS start_at,
            (date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC' AS end_at
    ), usage AS (
        SELECT
            COALESCE(
                SUM(GREATEST(total_bytes, 0)) FILTER (
                    WHERE NOT dual_bucket OR routing_pool != 'Pro-EC2-Pool'
                ),
                0
            ) AS included,
            COALESCE(
                SUM(GREATEST(total_bytes, 0)) FILTER (
                    WHERE dual_bucket AND routing_pool = 'Pro-EC2-Pool'
                ),
                0
            ) AS high_speed
        FROM public.traffic_minute_buckets b, bounds
        WHERE b.account_uuid = target
          AND b.rating_status != 'exempt'
          AND b.bucket_start >= bounds.start_at
          AND b.bucket_start < bounds.end_at
    ), allowance AS (
        SELECT
            GREATEST(0, p.included_quota_bytes - usage.included) AS included,
            GREATEST(0, p.high_speed_quota_bytes - usage.high_speed) AS high_speed,
            p.package_name
        FROM public.account_billing_profiles p, usage
        WHERE p.account_uuid = target
    )
    UPDATE public.account_quota_states q
    SET
        remaining_included_quota = allowance.included,
        remaining_high_speed_quota = allowance.high_speed,
        proxy_access_state = CASE
            WHEN q.quota_exhausted_pause
                AND lower(trim(allowance.package_name)) != 'paused'
                AND (allowance.included > 0 OR (dual_bucket AND allowance.high_speed > 0))
                THEN 'active'
            ELSE q.proxy_access_state
        END,
        quota_exhausted_pause = q.quota_exhausted_pause AND (
            lower(trim(allowance.package_name)) = 'paused'
            OR (allowance.included <= 0 AND (NOT dual_bucket OR allowance.high_speed <= 0))
        ),
        period_start = bounds.start_at,
        period_end = bounds.end_at,
        effective_at = now(),
        updated_at = now()
    FROM allowance, bounds
    WHERE q.account_uuid = target
      AND q.period_end <= now()
      AND EXISTS (
          SELECT 1
          FROM public.audit_logs a
          WHERE a.action = 'admin.monthly_usage.reset'
            AND a.details->>'target_uuid' = target::text
            AND (
                CASE
                    WHEN a.action = 'admin.monthly_usage.reset'
                        THEN (a.details->'after'->>'period_start')::timestamptz
                END
            ) = q.period_start
            AND (
                CASE
                    WHEN a.action = 'admin.monthly_usage.reset'
                        THEN (a.details->'after'->>'period_end')::timestamptz
                END
            ) = q.period_end
      );
END;
$$;


--
-- Name: guard_pending_account_credentials(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.guard_pending_account_credentials() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
  lifecycle_state text;
BEGIN
  IF TG_TABLE_NAME = 'bridge_credentials' THEN
    IF NEW.status <> 'active' THEN
      RETURN NEW;
    END IF;
  END IF;

  SELECT u.account_lifecycle_state INTO lifecycle_state
  FROM public.users u WHERE u.uuid = NEW.user_uuid FOR KEY SHARE;
  IF lifecycle_state = 'deletion_pending' THEN
    RAISE EXCEPTION 'account deletion is pending'
      USING ERRCODE = '23514', CONSTRAINT = 'users_deletion_pending_lock';
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: guard_pending_account_deletion(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.guard_pending_account_deletion() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF OLD.account_lifecycle_state = 'deletion_pending'
      AND (NEW.active OR NEW.account_lifecycle_state <> OLD.account_lifecycle_state) THEN
    RAISE EXCEPTION 'account deletion is pending'
      USING ERRCODE = '23514', CONSTRAINT = 'users_deletion_pending_lock';
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: keep_operator_proxy_pause(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.keep_operator_proxy_pause() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.proxy_access_state <> 'paused' THEN
        NEW.quota_exhausted_pause := false;
    END IF;
    IF NEW.operator_paused THEN
        NEW.proxy_access_state := 'paused';
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: reject_account_lifecycle_event_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.reject_account_lifecycle_event_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  RAISE EXCEPTION 'account lifecycle events are immutable'
    USING ERRCODE = '55000';
END;
$$;


--
-- Name: reject_finance_fact_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.reject_finance_fact_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_TABLE_NAME = 'finance_invoices'
     AND TG_OP = 'UPDATE'
     AND OLD.service_period_start IS NULL
     AND OLD.service_period_end IS NULL
     AND NEW.service_period_start IS NOT NULL
     AND NEW.service_period_end IS NOT NULL
     AND (to_jsonb(NEW) - 'service_period_start' - 'service_period_end') = (to_jsonb(OLD) - 'service_period_start' - 'service_period_end') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION '% is append-only; % is not permitted', TG_TABLE_NAME, TG_OP;
  RETURN OLD;
END;
$$;


--
-- Name: reject_referral_campaign_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.reject_referral_campaign_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN RAISE EXCEPTION '% is append-only; % is not permitted',TG_TABLE_NAME,TG_OP; END $$;


--
-- Name: reject_user_hard_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.reject_user_hard_delete() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  RAISE EXCEPTION 'users are retained; archive the account instead'
    USING ERRCODE = '55000';
END;
$$;


--
-- Name: set_updated_at(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.set_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;


--
-- Name: snapshot_referral_campaign(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.snapshot_referral_campaign() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE selected_revision BIGINT;
BEGIN
 SELECT revision INTO STRICT selected_revision FROM public.referral_campaign_revisions
 WHERE effective_at<=NEW.paid_at ORDER BY effective_at DESC,revision DESC LIMIT 1;
 INSERT INTO public.referral_reward_campaign_snapshots(reward_id,campaign_revision) VALUES(NEW.id,selected_revision);
 RETURN NEW;
END $$;


--
-- Name: validate_finance_invoice_subscription(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.validate_finance_invoice_subscription() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF NEW.subscription_uuid IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.subscriptions s
    WHERE s.uuid = NEW.subscription_uuid AND s.user_uuid = NEW.account_uuid
  ) THEN
    RAISE EXCEPTION 'subscription % does not belong to account %', NEW.subscription_uuid, NEW.account_uuid;
  END IF;
  RETURN NEW;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: account_billing_profiles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.account_billing_profiles (
    account_uuid uuid NOT NULL,
    package_name text DEFAULT 'default'::text NOT NULL,
    included_quota_bytes bigint DEFAULT 0 NOT NULL,
    base_price_per_byte double precision DEFAULT 0 NOT NULL,
    region_multiplier double precision DEFAULT 1.0 NOT NULL,
    line_multiplier double precision DEFAULT 1.0 NOT NULL,
    peak_multiplier double precision DEFAULT 1.0 NOT NULL,
    offpeak_multiplier double precision DEFAULT 1.0 NOT NULL,
    pricing_rule_version text DEFAULT 'pricing-default-v1'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    high_speed_quota_bytes bigint DEFAULT 0 NOT NULL
);


--
-- Name: account_lifecycle_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.account_lifecycle_events (
    transition_id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_uuid uuid NOT NULL,
    from_state text,
    to_state text NOT NULL,
    actor_type text NOT NULL,
    actor_ref text,
    reason text DEFAULT ''::text NOT NULL,
    request_id text,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT account_lifecycle_events_actor_type_ck CHECK ((actor_type = ANY (ARRAY['user'::text, 'admin'::text, 'system'::text, 'service'::text]))),
    CONSTRAINT account_lifecycle_events_from_state_ck CHECK (((from_state IS NULL) OR (from_state = ANY (ARRAY['active'::text, 'archived'::text, 'self_cancelled'::text, 'reactivation_pending'::text])))),
    CONSTRAINT account_lifecycle_events_metadata_object_ck CHECK ((jsonb_typeof(metadata) = 'object'::text)),
    CONSTRAINT account_lifecycle_events_state_change_ck CHECK (((from_state IS NULL) OR (from_state <> to_state))),
    CONSTRAINT account_lifecycle_events_to_state_ck CHECK ((to_state = ANY (ARRAY['active'::text, 'archived'::text, 'self_cancelled'::text, 'reactivation_pending'::text, 'deletion_pending'::text])))
);


--
-- Name: TABLE account_lifecycle_events; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.account_lifecycle_events IS 'Immutable lifecycle transition audit records. Keep events when an account is archived; user deletion is restricted.';


--
-- Name: account_policy_snapshots; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.account_policy_snapshots (
    account_uuid uuid NOT NULL,
    policy_version text NOT NULL,
    auth_state text DEFAULT 'active'::text NOT NULL,
    rate_profile text DEFAULT 'standard'::text NOT NULL,
    conn_profile text DEFAULT 'standard'::text NOT NULL,
    eligible_node_groups jsonb DEFAULT '[]'::jsonb NOT NULL,
    preferred_strategy text DEFAULT 'ewma'::text NOT NULL,
    degrade_mode text DEFAULT 'deny'::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: account_quota_states; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.account_quota_states (
    account_uuid uuid NOT NULL,
    remaining_included_quota bigint DEFAULT 0 NOT NULL,
    current_balance double precision DEFAULT 0 NOT NULL,
    arrears boolean DEFAULT false NOT NULL,
    throttle_state text DEFAULT 'normal'::text NOT NULL,
    suspend_state text DEFAULT 'active'::text NOT NULL,
    proxy_access_state text DEFAULT 'active'::text NOT NULL,
    last_rated_bucket_at timestamp with time zone,
    effective_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    arrears_since timestamp with time zone,
    period_start timestamp with time zone,
    period_end timestamp with time zone,
    remaining_high_speed_quota bigint DEFAULT 0 NOT NULL,
    operator_paused boolean DEFAULT false NOT NULL,
    quota_exhausted_pause boolean DEFAULT false NOT NULL
);


--
-- Name: admin_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_settings (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    module_key text NOT NULL,
    role text NOT NULL,
    enabled boolean NOT NULL,
    version bigint NOT NULL,
    origin_node text DEFAULT 'local'::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: ads_provider_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ads_provider_settings (
    id text NOT NULL,
    config_json text NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    updated_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ads_provider_settings_version_check CHECK ((version >= 1))
);


--
-- Name: agents; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agents (
    id text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    groups jsonb DEFAULT '[]'::jsonb NOT NULL,
    healthy boolean DEFAULT false NOT NULL,
    last_heartbeat timestamp with time zone,
    clients_count integer DEFAULT 0 NOT NULL,
    sync_revision text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_logs (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    action text DEFAULT ''::text NOT NULL,
    actor_uuid uuid,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    event_id text,
    tenant_id text,
    product_id text,
    actor_id text,
    source text,
    request_id text,
    occurred_at timestamp with time zone
);


--
-- Name: billing_ledger; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.billing_ledger (
    id uuid NOT NULL,
    account_uuid uuid NOT NULL,
    bucket_start timestamp with time zone NOT NULL,
    bucket_end timestamp with time zone NOT NULL,
    entry_type text NOT NULL,
    rated_bytes bigint DEFAULT 0 NOT NULL,
    amount_delta double precision DEFAULT 0 NOT NULL,
    balance_after double precision DEFAULT 0 NOT NULL,
    pricing_rule_version text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: billing_plans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.billing_plans (
    plan_id text NOT NULL,
    stripe_price_id text,
    display_name text DEFAULT ''::text NOT NULL,
    kind text DEFAULT 'subscription'::text NOT NULL,
    included_quota_bytes bigint DEFAULT 0 NOT NULL,
    package_name text DEFAULT 'default'::text NOT NULL,
    price_amount bigint DEFAULT 0 NOT NULL,
    price_currency text DEFAULT ''::text NOT NULL,
    price_unit text DEFAULT ''::text NOT NULL,
    price_multipliers jsonb DEFAULT '{}'::jsonb NOT NULL,
    features jsonb DEFAULT '{}'::jsonb NOT NULL,
    trial_days integer DEFAULT 0 NOT NULL,
    active boolean DEFAULT true NOT NULL,
    sort_order integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    high_speed_quota_bytes bigint DEFAULT 0 NOT NULL
);


--
-- Name: billing_source_sync_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.billing_source_sync_state (
    source_id text NOT NULL,
    last_completed_until timestamp with time zone,
    last_attempted_at timestamp with time zone,
    last_succeeded_at timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: bridge_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.bridge_credentials (
    credential_uuid uuid NOT NULL,
    user_uuid uuid NOT NULL,
    tenant_id text NOT NULL,
    token_hash text,
    token_prefix text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    source text DEFAULT 'generated'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone
);


--
-- Name: core_entitlement_decisions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.core_entitlement_decisions (
    tenant_id text NOT NULL,
    product_id text NOT NULL,
    status text NOT NULL,
    allowed_actions jsonb DEFAULT '[]'::jsonb NOT NULL,
    quotas jsonb DEFAULT '{}'::jsonb NOT NULL,
    valid_until timestamp with time zone,
    source text NOT NULL,
    decision_version bigint NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT core_entitlement_decisions_decision_version_check CHECK ((decision_version >= 1))
);


--
-- Name: core_idempotency_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.core_idempotency_keys (
    tenant_id text NOT NULL,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    payload_digest text NOT NULL,
    status_code integer NOT NULL,
    response_body jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: core_usage_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.core_usage_events (
    tenant_id text NOT NULL,
    product_id text NOT NULL,
    event_id text NOT NULL,
    actor_id text NOT NULL,
    source text NOT NULL,
    unit text NOT NULL,
    quantity double precision NOT NULL,
    occurred_at timestamp with time zone NOT NULL,
    request_id text NOT NULL,
    dimensions jsonb DEFAULT '{}'::jsonb NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT core_usage_events_quantity_check CHECK ((quantity >= (0)::double precision))
);


--
-- Name: email_blacklist; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_blacklist (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    email text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: email_campaigns; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_campaigns (
    id text NOT NULL,
    version bigint NOT NULL,
    kind text NOT NULL,
    subject text NOT NULL,
    body text NOT NULL,
    action_label text NOT NULL,
    action_url text NOT NULL,
    audience text NOT NULL,
    delivery_mode text NOT NULL,
    status text NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: email_deliveries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_deliveries (
    id text NOT NULL,
    dedupe_key text NOT NULL,
    campaign_id text NOT NULL,
    step_id text NOT NULL,
    user_id text NOT NULL,
    email text NOT NULL,
    subject text NOT NULL,
    body text NOT NULL,
    action_label text NOT NULL,
    action_url text NOT NULL,
    category text NOT NULL,
    delivery_mode text NOT NULL,
    audience text NOT NULL,
    status text NOT NULL,
    attempts bigint NOT NULL,
    due_at timestamp with time zone NOT NULL,
    lease_token text NOT NULL,
    lease_until timestamp with time zone,
    sent_at timestamp with time zone,
    last_error text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: email_management_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_management_settings (
    id text NOT NULL,
    version bigint NOT NULL,
    company_name text NOT NULL,
    postal_address text NOT NULL,
    contact_email text NOT NULL,
    console_url text NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    slack_invite_url text DEFAULT ''::text NOT NULL,
    slack_invite_expires_at timestamp with time zone
);


--
-- Name: email_onboarding_steps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_onboarding_steps (
    id text NOT NULL,
    version bigint NOT NULL,
    enabled boolean NOT NULL,
    subject text NOT NULL,
    body text NOT NULL,
    action_label text NOT NULL,
    action_url text NOT NULL,
    delay_hours bigint NOT NULL,
    activated_at timestamp with time zone NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    subject_en text DEFAULT ''::text NOT NULL,
    body_en text DEFAULT ''::text NOT NULL,
    action_label_en text DEFAULT ''::text NOT NULL,
    max_age_hours bigint DEFAULT 0 NOT NULL,
    skip_paid_subscribers boolean DEFAULT false NOT NULL
);


--
-- Name: email_preference_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_preference_events (
    id text NOT NULL,
    user_id text NOT NULL,
    source text NOT NULL,
    policy_version text NOT NULL,
    preferences text NOT NULL,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: email_preference_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_preference_tokens (
    hash text NOT NULL,
    user_id text NOT NULL,
    email text NOT NULL,
    purpose text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);


--
-- Name: email_preferences; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_preferences (
    user_id text NOT NULL,
    product_updates boolean NOT NULL,
    tutorials boolean NOT NULL,
    offers boolean NOT NULL,
    frequency text NOT NULL,
    version bigint NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: email_recipient_leases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_recipient_leases (
    user_id text NOT NULL,
    token text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);


--
-- Name: email_suppressions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_suppressions (
    email text NOT NULL,
    reason text NOT NULL,
    updated_by text NOT NULL,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: finance_invoices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.finance_invoices (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    idempotency_key text NOT NULL,
    account_uuid uuid NOT NULL,
    subscription_uuid uuid,
    provider text DEFAULT 'local'::text NOT NULL,
    provider_invoice_id text,
    amount_minor bigint NOT NULL,
    currency character(3) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    due_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    service_period_start timestamp with time zone,
    service_period_end timestamp with time zone,
    CONSTRAINT finance_invoices_amount_minor_check CHECK ((amount_minor >= 0)),
    CONSTRAINT finance_invoices_currency_check CHECK ((currency ~ '^[A-Z]{3}$'::text)),
    CONSTRAINT finance_invoices_service_period_ck CHECK ((((service_period_start IS NULL) = (service_period_end IS NULL)) AND ((service_period_start IS NULL) OR (service_period_start < service_period_end))))
);


--
-- Name: finance_operation_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.finance_operation_events (
    id bigint NOT NULL,
    operation_id uuid NOT NULL,
    attempt integer NOT NULL,
    event_type text NOT NULL,
    status text NOT NULL,
    provider_operation_id text,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT finance_operation_events_attempt_check CHECK ((attempt > 0))
);


--
-- Name: finance_operation_events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.finance_operation_events ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.finance_operation_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: finance_operations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.finance_operations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    idempotency_key text NOT NULL,
    operation_type text NOT NULL,
    target_type text DEFAULT ''::text NOT NULL,
    target_id text DEFAULT ''::text NOT NULL,
    provider text DEFAULT 'local'::text NOT NULL,
    provider_operation_id text,
    status text DEFAULT 'pending'::text NOT NULL,
    attempt_count integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    request jsonb DEFAULT '{}'::jsonb NOT NULL,
    response jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT finance_operations_attempt_count_check CHECK ((attempt_count >= 0)),
    CONSTRAINT finance_operations_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'in_progress'::text, 'succeeded'::text, 'failed'::text, 'reconcile_needed'::text])))
);


--
-- Name: finance_payments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.finance_payments (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    idempotency_key text NOT NULL,
    invoice_id uuid NOT NULL,
    account_uuid uuid NOT NULL,
    provider text DEFAULT 'local'::text NOT NULL,
    provider_payment_id text,
    amount_minor bigint NOT NULL,
    currency character(3) NOT NULL,
    paid_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT finance_payments_amount_minor_check CHECK ((amount_minor > 0)),
    CONSTRAINT finance_payments_currency_check CHECK ((currency ~ '^[A-Z]{3}$'::text))
);


--
-- Name: finance_refunds; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.finance_refunds (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    idempotency_key text NOT NULL,
    payment_id uuid NOT NULL,
    provider text DEFAULT 'local'::text NOT NULL,
    provider_refund_id text,
    amount_minor bigint NOT NULL,
    currency character(3) NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    refunded_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT finance_refunds_amount_minor_check CHECK ((amount_minor > 0)),
    CONSTRAINT finance_refunds_currency_check CHECK ((currency ~ '^[A-Z]{3}$'::text))
);


--
-- Name: homepage_video_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.homepage_video_settings (
    uuid uuid NOT NULL,
    domain_key text NOT NULL,
    video_url text NOT NULL,
    poster_url text DEFAULT ''::text NOT NULL,
    updated_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: identities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identities (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    provider text NOT NULL,
    external_id text NOT NULL,
    user_uuid uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 0 NOT NULL,
    origin_node text DEFAULT 'local'::text NOT NULL
);


--
-- Name: mfa_recovery_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mfa_recovery_codes (
    id uuid NOT NULL,
    user_uuid uuid NOT NULL,
    batch_uuid uuid NOT NULL,
    code_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    failed_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    consumed_at timestamp with time zone,
    revoked_at timestamp with time zone,
    CONSTRAINT mfa_recovery_codes_attempts_ck CHECK ((failed_attempts >= 0)),
    CONSTRAINT mfa_recovery_codes_hash_ck CHECK ((length(code_hash) > 0)),
    CONSTRAINT mfa_recovery_codes_terminal_state_ck CHECK (((consumed_at IS NULL) OR (revoked_at IS NULL)))
);


--
-- Name: TABLE mfa_recovery_codes; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.mfa_recovery_codes IS 'One-time MFA recovery code hashes; plaintext values are returned only on issuance.';


--
-- Name: mfa_reset_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mfa_reset_requests (
    id uuid NOT NULL,
    user_uuid uuid NOT NULL,
    email_snapshot text NOT NULL,
    mfa_fingerprint text NOT NULL,
    code_hash text NOT NULL,
    status text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    review_reason text DEFAULT ''::text NOT NULL,
    reviewer_uuid uuid,
    failed_attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    authorized_at timestamp with time zone,
    reviewed_at timestamp with time zone,
    CONSTRAINT mfa_reset_requests_failed_attempts_check CHECK ((failed_attempts >= 0)),
    CONSTRAINT mfa_reset_requests_status_check CHECK ((status = ANY (ARRAY['pending_email'::text, 'pending_review'::text, 'approved'::text, 'rejected'::text, 'expired'::text])))
);


--
-- Name: network_team_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_team_members (
    user_uuid uuid NOT NULL,
    team_id text,
    dedicated_only boolean DEFAULT true NOT NULL,
    CONSTRAINT network_team_members_check CHECK (((team_id IS NULL) OR dedicated_only))
);


--
-- Name: network_teams; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_teams (
    id text NOT NULL,
    name text NOT NULL,
    member_limit integer NOT NULL,
    valid_from timestamp with time zone NOT NULL,
    valid_until timestamp with time zone NOT NULL,
    active boolean DEFAULT false NOT NULL,
    CONSTRAINT network_teams_check CHECK ((valid_until > valid_from)),
    CONSTRAINT network_teams_member_limit_check CHECK ((member_limit > 0))
);


--
-- Name: node_health_snapshots; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.node_health_snapshots (
    node_id text NOT NULL,
    region text DEFAULT ''::text NOT NULL,
    line_code text DEFAULT ''::text NOT NULL,
    pricing_group text DEFAULT ''::text NOT NULL,
    stats_enabled boolean DEFAULT false NOT NULL,
    xray_revision text DEFAULT ''::text NOT NULL,
    healthy boolean DEFAULT false NOT NULL,
    latency_ms integer DEFAULT 0 NOT NULL,
    error_rate double precision DEFAULT 0 NOT NULL,
    active_connections integer DEFAULT 0 NOT NULL,
    health_score double precision DEFAULT 0 NOT NULL,
    sampled_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: nodes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.nodes (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    location text NOT NULL,
    address text NOT NULL,
    port integer DEFAULT 443 NOT NULL,
    server_name text,
    protocols jsonb DEFAULT '[]'::jsonb NOT NULL,
    available boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 0 NOT NULL,
    origin_node text DEFAULT 'local'::text NOT NULL
);


--
-- Name: oauth_exchange_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oauth_exchange_codes (
    code text NOT NULL,
    session_token text NOT NULL,
    session_expires_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: overlay_config_acks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_config_acks (
    user_uuid uuid NOT NULL,
    device_id text NOT NULL,
    network_id text DEFAULT 'xworkmate-private'::text NOT NULL,
    revision text NOT NULL,
    digest text DEFAULT ''::text NOT NULL,
    applied_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: overlay_device_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_device_credentials (
    id text NOT NULL,
    device_id text NOT NULL,
    credential_id text NOT NULL,
    token_hash text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_device_telemetry; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_device_telemetry (
    network_id text NOT NULL,
    device_id text NOT NULL,
    role text DEFAULT 'one'::text NOT NULL,
    healthy boolean DEFAULT false NOT NULL,
    connection_mode text DEFAULT ''::text NOT NULL,
    applied_config_id text DEFAULT ''::text NOT NULL,
    applied_generation bigint DEFAULT 0 NOT NULL,
    active_path text DEFAULT ''::text NOT NULL,
    endpoint text DEFAULT ''::text NOT NULL,
    rtt_ms bigint DEFAULT 0 NOT NULL,
    rx_bytes bigint DEFAULT 0 NOT NULL,
    tx_bytes bigint DEFAULT 0 NOT NULL,
    internet_rx_bytes bigint DEFAULT 0 NOT NULL,
    internet_tx_bytes bigint DEFAULT 0 NOT NULL,
    private_rx_bytes bigint DEFAULT 0 NOT NULL,
    private_tx_bytes bigint DEFAULT 0 NOT NULL,
    latest_handshake_at timestamp with time zone,
    peers_json text DEFAULT '[]'::text NOT NULL,
    top_apps_json text DEFAULT '[]'::text NOT NULL,
    sampled_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_devices (
    id text NOT NULL,
    user_uuid uuid NOT NULL,
    network_id text NOT NULL,
    name text NOT NULL,
    platform text NOT NULL,
    hostname text NOT NULL,
    wireguard_public_key text NOT NULL,
    wireguard_address text NOT NULL,
    last_seen_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    user_id text,
    role text DEFAULT 'one'::text NOT NULL,
    status text NOT NULL
);


--
-- Name: overlay_enrollment_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_enrollment_sessions (
    id text NOT NULL,
    device_id text NOT NULL,
    token_hash text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_invites; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_invites (
    id text NOT NULL,
    network_id text NOT NULL,
    token_hash text NOT NULL,
    device_id text,
    platform text,
    role text DEFAULT 'one'::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    remaining_uses bigint NOT NULL,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_network_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_network_members (
    id text NOT NULL,
    network_id text NOT NULL,
    user_id text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_networks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_networks (
    id text NOT NULL,
    display_name text NOT NULL,
    cidr text NOT NULL,
    gateway_id text NOT NULL,
    gateway_wireguard_key text NOT NULL,
    gateway_wireguard_address text DEFAULT ''::text NOT NULL,
    gateway_endpoint_host text NOT NULL,
    gateway_endpoint_port bigint NOT NULL,
    transport_server_name text NOT NULL,
    transport_port bigint NOT NULL,
    transport_auth_id text NOT NULL,
    transport_kind text DEFAULT 'vless-xhttp'::text NOT NULL,
    transport_path text DEFAULT '/xconnect'::text NOT NULL,
    transport_mode text DEFAULT 'auto'::text NOT NULL,
    transport_host text DEFAULT ''::text NOT NULL,
    gateway_frontend text DEFAULT ''::text NOT NULL,
    gateway_listen_socket text DEFAULT ''::text NOT NULL,
    connection_mode text DEFAULT 'wg_vless_l3'::text NOT NULL,
    owner_user_id text,
    policy_json text DEFAULT ''::text NOT NULL,
    config_generation bigint DEFAULT 1 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_nodes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_nodes (
    id text NOT NULL,
    network_id text DEFAULT 'xworkmate-private'::text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    role text DEFAULT 'gateway'::text NOT NULL,
    region text DEFAULT ''::text NOT NULL,
    wireguard_public_key text NOT NULL,
    wireguard_address text NOT NULL,
    endpoint_host text NOT NULL,
    endpoint_port integer DEFAULT 2443 NOT NULL,
    transport_type text DEFAULT 'vless-tls'::text NOT NULL,
    transport_security text DEFAULT 'tls'::text NOT NULL,
    transport_path text DEFAULT ''::text NOT NULL,
    transport_mode text DEFAULT ''::text NOT NULL,
    transport_uuid text DEFAULT ''::text NOT NULL,
    healthy boolean DEFAULT false NOT NULL,
    last_heartbeat timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: overlay_registrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_registrations (
    id text NOT NULL,
    network_id text NOT NULL,
    owner_user_id text NOT NULL,
    device_id text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    hostname text DEFAULT ''::text NOT NULL,
    platform text NOT NULL,
    wireguard_public_key text NOT NULL,
    wireguard_public_key_fingerprint text NOT NULL,
    token_hash text NOT NULL,
    status text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    approved_at timestamp with time zone,
    rejected_at timestamp with time zone,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: overlay_signed_config_acks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.overlay_signed_config_acks (
    id text NOT NULL,
    device_id text NOT NULL,
    network_id text NOT NULL,
    generation bigint NOT NULL,
    config_id text NOT NULL,
    applied_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone NOT NULL
);


--
-- Name: password_recovery_challenges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.password_recovery_challenges (
    id uuid NOT NULL,
    user_uuid uuid NOT NULL,
    email_snapshot text NOT NULL,
    challenge_kind text NOT NULL,
    secret_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    failed_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    consumed_at timestamp with time zone,
    invalidated_at timestamp with time zone,
    CONSTRAINT password_recovery_challenges_attempts_ck CHECK ((failed_attempts >= 0)),
    CONSTRAINT password_recovery_challenges_hash_ck CHECK ((length(secret_hash) > 0)),
    CONSTRAINT password_recovery_challenges_kind_ck CHECK ((challenge_kind = ANY (ARRAY['token'::text, 'code'::text, 'account_deletion_email'::text]))),
    CONSTRAINT password_recovery_challenges_terminal_state_ck CHECK (((consumed_at IS NULL) OR (invalidated_at IS NULL)))
);


--
-- Name: TABLE password_recovery_challenges; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.password_recovery_challenges IS 'Durable, expiring, one-time password recovery challenges; secrets are stored only as hashes.';


--
-- Name: rbac_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.rbac_permissions (
    permission_key text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: rbac_role_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.rbac_role_permissions (
    role_key text NOT NULL,
    permission_key text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: rbac_roles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.rbac_roles (
    role_key text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    priority integer DEFAULT 100 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: referral_campaign_revisions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_campaign_revisions (
    revision bigint NOT NULL,
    enabled boolean NOT NULL,
    starts_at timestamp with time zone,
    ends_at timestamp with time zone,
    effective_at timestamp with time zone NOT NULL,
    actor_uuid uuid,
    reason text NOT NULL,
    cashback_bps integer DEFAULT 1000 NOT NULL,
    annual_bonus_days integer DEFAULT 30 NOT NULL,
    CONSTRAINT referral_campaign_revisions_annual_bonus_days_check CHECK ((annual_bonus_days = 30)),
    CONSTRAINT referral_campaign_revisions_cashback_bps_check CHECK ((cashback_bps = 1000)),
    CONSTRAINT referral_campaign_revisions_check CHECK (((starts_at IS NULL) OR (ends_at IS NULL) OR (starts_at < ends_at))),
    CONSTRAINT referral_campaign_revisions_reason_check CHECK (((length(btrim(reason)) >= 1) AND (length(btrim(reason)) <= 500)))
);


--
-- Name: referral_campaign_revisions_revision_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.referral_campaign_revisions_revision_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: referral_campaign_revisions_revision_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.referral_campaign_revisions_revision_seq OWNED BY public.referral_campaign_revisions.revision;


--
-- Name: referral_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_codes (
    user_uuid uuid NOT NULL,
    code text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT referral_codes_code_check CHECK ((code ~ '^[A-Z0-9]{8,16}$'::text))
);


--
-- Name: referral_payment_risks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_payment_risks (
    source_key text NOT NULL,
    provider_invoice_id text NOT NULL,
    risk_type text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT referral_payment_risks_risk_type_check CHECK ((risk_type = ANY (ARRAY['refund'::text, 'dispute'::text])))
);


--
-- Name: referral_reward_campaign_snapshots; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_reward_campaign_snapshots (
    reward_id uuid NOT NULL,
    campaign_revision bigint NOT NULL
);


--
-- Name: referral_reward_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_reward_events (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    reward_id uuid NOT NULL,
    source_key text NOT NULL,
    event_type text NOT NULL,
    amount_delta_minor bigint NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    actor_uuid uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT referral_reward_events_amount_delta_minor_check CHECK ((amount_delta_minor <> 0)),
    CONSTRAINT referral_reward_events_event_type_check CHECK ((event_type = ANY (ARRAY['award'::text, 'reversal'::text])))
);


--
-- Name: referral_rewards; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_rewards (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    referral_id uuid NOT NULL,
    provider_invoice_id text NOT NULL,
    referrer_uuid uuid NOT NULL,
    invitee_uuid uuid NOT NULL,
    plan_id text NOT NULL,
    product_slug text NOT NULL,
    paid_minor bigint NOT NULL,
    reward_minor bigint NOT NULL,
    currency character(3) NOT NULL,
    paid_at timestamp with time zone NOT NULL,
    eligible_at timestamp with time zone NOT NULL,
    annual_days integer DEFAULT 0 NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT referral_rewards_annual_days_check CHECK ((annual_days = ANY (ARRAY[0, 30]))),
    CONSTRAINT referral_rewards_currency_check CHECK ((currency ~ '^[A-Z]{3}$'::text)),
    CONSTRAINT referral_rewards_paid_minor_check CHECK ((paid_minor > 0)),
    CONSTRAINT referral_rewards_product_slug_check CHECK ((product_slug = 'xconnect'::text)),
    CONSTRAINT referral_rewards_reward_minor_check CHECK ((reward_minor >= 0)),
    CONSTRAINT referral_rewards_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'eligible'::text, 'settled'::text, 'reversed'::text])))
);


--
-- Name: referral_settlement_items; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_settlement_items (
    settlement_id uuid NOT NULL,
    reward_id uuid NOT NULL,
    amount_minor bigint NOT NULL,
    CONSTRAINT referral_settlement_items_amount_minor_check CHECK ((amount_minor <> 0))
);


--
-- Name: referral_settlements; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_settlements (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    referrer_uuid uuid NOT NULL,
    currency character(3) NOT NULL,
    amount_minor bigint NOT NULL,
    status text DEFAULT 'pending_review'::text NOT NULL,
    payout_reference text DEFAULT ''::text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    completed_by uuid,
    reason text DEFAULT ''::text NOT NULL,
    CONSTRAINT referral_settlements_amount_minor_check CHECK ((amount_minor > 0)),
    CONSTRAINT referral_settlements_currency_check CHECK ((currency ~ '^[A-Z]{3}$'::text)),
    CONSTRAINT referral_settlements_status_check CHECK ((status = ANY (ARRAY['pending_review'::text, 'paid'::text, 'rejected'::text])))
);


--
-- Name: referral_verified_invoices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referral_verified_invoices (
    invoice_id uuid NOT NULL,
    provider_price_id text NOT NULL,
    plan_id text NOT NULL,
    product_slug text DEFAULT 'xconnect'::text NOT NULL,
    verified_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT referral_verified_invoices_plan_id_check CHECK ((plan_id = ANY (ARRAY['PRO-MONTHLY'::text, 'PRO-YEARLY'::text, 'PRO-MONTHLY-V2'::text, 'PRO-YEARLY-V2'::text]))),
    CONSTRAINT referral_verified_invoices_product_slug_check CHECK ((product_slug = 'xconnect'::text)),
    CONSTRAINT referral_verified_invoices_provider_price_id_check CHECK ((length(provider_price_id) > 0))
);


--
-- Name: referrals; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.referrals (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    referrer_uuid uuid NOT NULL,
    invitee_uuid uuid NOT NULL,
    referral_code text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT referrals_no_self_ck CHECK ((referrer_uuid <> invitee_uuid))
);


--
-- Name: sandbox_bindings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sandbox_bindings (
    id bigint NOT NULL,
    agent_id text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: sandbox_bindings_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.sandbox_bindings_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: sandbox_bindings_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.sandbox_bindings_id_seq OWNED BY public.sandbox_bindings.id;


--
-- Name: sandbox_trials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sandbox_trials (
    user_id uuid NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    started_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    quota_bytes bigint DEFAULT 5000000000 NOT NULL,
    used_bytes bigint DEFAULT 0 NOT NULL,
    ended_at timestamp with time zone,
    end_reason text DEFAULT ''::text NOT NULL,
    original_transaction_id text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sandbox_trials_end_reason_check CHECK ((end_reason = ANY (ARRAY[''::text, 'time_limit'::text, 'quota_exceeded'::text, 'revoked'::text]))),
    CONSTRAINT sandbox_trials_quota_bytes_check CHECK ((quota_bytes > 0)),
    CONSTRAINT sandbox_trials_status_check CHECK ((status = ANY (ARRAY['active'::text, 'expired'::text, 'revoked'::text]))),
    CONSTRAINT sandbox_trials_used_bytes_check CHECK ((used_bytes >= 0))
);


--
-- Name: scheduler_decisions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scheduler_decisions (
    id uuid NOT NULL,
    account_uuid uuid,
    node_group text DEFAULT ''::text NOT NULL,
    strategy text DEFAULT ''::text NOT NULL,
    decision text DEFAULT ''::text NOT NULL,
    generated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sessions (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    token text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    user_uuid uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 0 NOT NULL,
    origin_node text DEFAULT 'local'::text NOT NULL
);


--
-- Name: stripe_webhook_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.stripe_webhook_events (
    event_id text NOT NULL,
    event_type text DEFAULT ''::text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    status text DEFAULT 'received'::text NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    processed_at timestamp with time zone
);


--
-- Name: subscription_extension_ledger; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.subscription_extension_ledger (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    reward_id uuid NOT NULL,
    user_uuid uuid NOT NULL,
    subscription_uuid uuid NOT NULL,
    days integer NOT NULL,
    effective_from timestamp with time zone NOT NULL,
    effective_until timestamp with time zone NOT NULL,
    status text DEFAULT 'applied'::text NOT NULL,
    reversal_source_key text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT subscription_extension_ledger_check CHECK ((effective_until > effective_from)),
    CONSTRAINT subscription_extension_ledger_days_check CHECK ((days = 30)),
    CONSTRAINT subscription_extension_ledger_status_check CHECK ((status = ANY (ARRAY['applied'::text, 'reversed'::text])))
);


--
-- Name: subscription_lifecycle_states; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.subscription_lifecycle_states (
    account_uuid uuid NOT NULL,
    version bigint DEFAULT 0 NOT NULL,
    last_change_at timestamp with time zone,
    operation_id uuid,
    pending_plan_id text DEFAULT ''::text NOT NULL,
    effective_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT subscription_lifecycle_states_check CHECK (((pending_plan_id = ''::text) = (effective_at IS NULL))),
    CONSTRAINT subscription_lifecycle_states_version_check CHECK ((version >= 0))
);


--
-- Name: subscription_records; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.subscription_records (
    user_uuid uuid NOT NULL,
    subscription_type text DEFAULT ''::text NOT NULL,
    monthly_quota_bytes bigint DEFAULT 0 NOT NULL,
    annual_quota_bytes bigint DEFAULT 0 NOT NULL,
    fee_minor bigint DEFAULT 0 NOT NULL,
    payment_status text DEFAULT ''::text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    valid_from timestamp with time zone,
    valid_until timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT subscription_records_annual_quota_bytes_check CHECK ((annual_quota_bytes >= 0)),
    CONSTRAINT subscription_records_fee_minor_check CHECK ((fee_minor >= 0)),
    CONSTRAINT subscription_records_monthly_quota_bytes_check CHECK ((monthly_quota_bytes >= 0)),
    CONSTRAINT subscription_records_validity_ck CHECK (((valid_until IS NULL) OR (valid_from IS NULL) OR (valid_until >= valid_from)))
);


--
-- Name: subscriptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.subscriptions (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    user_uuid uuid NOT NULL,
    provider text NOT NULL,
    payment_method text DEFAULT 'paypal'::text NOT NULL,
    kind text DEFAULT 'subscription'::text NOT NULL,
    plan_id text,
    external_id text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    payment_qr text,
    meta jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    cancelled_at timestamp with time zone
);


--
-- Name: task_namespaces; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.task_namespaces (
    id text NOT NULL,
    account_uuid uuid NOT NULL,
    slug text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    max_active_runs integer DEFAULT 2 NOT NULL,
    last_claimed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_namespaces_max_active_runs_check CHECK (((max_active_runs > 0) AND (max_active_runs <= 2)))
);


--
-- Name: task_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.task_runs (
    id text NOT NULL,
    account_uuid uuid NOT NULL,
    namespace_id text NOT NULL,
    session_id text NOT NULL,
    client_request_id text DEFAULT ''::text NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    not_before timestamp with time zone DEFAULT now() NOT NULL,
    attempt integer DEFAULT 0 NOT NULL,
    lease_owner text DEFAULT ''::text NOT NULL,
    lease_token_hash text DEFAULT ''::text NOT NULL,
    lease_expires_at timestamp with time zone,
    fence bigint DEFAULT 0 NOT NULL,
    routing jsonb DEFAULT '{}'::jsonb NOT NULL,
    bridge_task_ref text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_runs_routing_check CHECK ((jsonb_typeof(routing) = 'object'::text)),
    CONSTRAINT task_runs_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'running'::text, 'completed'::text, 'failed'::text, 'cancelled'::text])))
);


--
-- Name: task_session_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.task_session_events (
    session_id text NOT NULL,
    seq bigint NOT NULL,
    event_type text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    actor_id text DEFAULT ''::text NOT NULL,
    client_request_id text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_session_events_payload_check CHECK ((jsonb_typeof(payload) = 'object'::text)),
    CONSTRAINT task_session_events_payload_check1 CHECK ((octet_length((payload)::text) <= 16384))
);


--
-- Name: task_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.task_sessions (
    id text NOT NULL,
    account_uuid uuid NOT NULL,
    namespace_id text NOT NULL,
    title text DEFAULT ''::text NOT NULL,
    snapshot_version bigint DEFAULT 0 NOT NULL,
    last_event_seq bigint DEFAULT 0 NOT NULL,
    lifecycle_state text DEFAULT 'ready'::text NOT NULL,
    context_summary jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_sessions_context_summary_check CHECK ((jsonb_typeof(context_summary) = 'object'::text)),
    CONSTRAINT task_sessions_context_summary_check1 CHECK ((octet_length((context_summary)::text) <= 131072))
);


--
-- Name: team_agent_enrollments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.team_agent_enrollments (
    agent_id text NOT NULL,
    suggested_team_id text DEFAULT ''::text NOT NULL,
    assigned_team_id text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    decided_by text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT team_agent_enrollments_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text, 'revoked'::text])))
);


--
-- Name: tenant_domains; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_domains (
    id text NOT NULL,
    tenant_id text NOT NULL,
    domain text NOT NULL,
    kind text NOT NULL,
    is_primary boolean DEFAULT false NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: tenant_memberships; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_memberships (
    tenant_id text NOT NULL,
    user_id text NOT NULL,
    role text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: tenants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenants (
    id text NOT NULL,
    name text NOT NULL,
    edition text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: traffic_minute_buckets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.traffic_minute_buckets (
    bucket_start timestamp with time zone NOT NULL,
    node_id text NOT NULL,
    account_uuid uuid NOT NULL,
    region text DEFAULT ''::text NOT NULL,
    line_code text DEFAULT ''::text NOT NULL,
    uplink_bytes bigint DEFAULT 0 NOT NULL,
    downlink_bytes bigint DEFAULT 0 NOT NULL,
    total_bytes bigint DEFAULT 0 NOT NULL,
    multiplier double precision DEFAULT 1.0 NOT NULL,
    rating_status text DEFAULT 'pending'::text NOT NULL,
    source_revision text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    routing_pool text DEFAULT ''::text NOT NULL
);


--
-- Name: traffic_stat_checkpoints; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.traffic_stat_checkpoints (
    node_id text NOT NULL,
    account_uuid uuid NOT NULL,
    last_uplink_total bigint DEFAULT 0 NOT NULL,
    last_downlink_total bigint DEFAULT 0 NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    xray_revision text DEFAULT ''::text NOT NULL,
    reset_epoch bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    username text NOT NULL,
    password text NOT NULL,
    email text,
    role text DEFAULT 'user'::text NOT NULL,
    level integer DEFAULT 20 NOT NULL,
    groups jsonb DEFAULT '[]'::jsonb NOT NULL,
    permissions jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 0 NOT NULL,
    origin_node text DEFAULT 'local'::text NOT NULL,
    mfa_totp_secret text,
    mfa_enabled boolean DEFAULT false NOT NULL,
    mfa_secret_issued_at timestamp with time zone,
    mfa_confirmed_at timestamp with time zone,
    email_verified_at timestamp with time zone,
    email_verified boolean GENERATED ALWAYS AS ((email_verified_at IS NOT NULL)) STORED,
    active boolean DEFAULT true NOT NULL,
    proxy_uuid uuid NOT NULL,
    proxy_uuid_expires_at timestamp with time zone,
    subscription_valid_from timestamp with time zone,
    subscription_valid_until timestamp with time zone,
    last_active_at timestamp with time zone,
    archived_at timestamp with time zone,
    account_lifecycle_state text DEFAULT 'active'::text NOT NULL,
    account_lifecycle_changed_at timestamp with time zone,
    account_lifecycle_actor_type text,
    account_lifecycle_actor_ref text,
    account_lifecycle_reason text,
    account_lifecycle_transition_id uuid,
    CONSTRAINT users_account_lifecycle_state_ck CHECK ((account_lifecycle_state = ANY (ARRAY['active'::text, 'archived'::text, 'self_cancelled'::text, 'reactivation_pending'::text, 'deletion_pending'::text]))),
    CONSTRAINT users_deletion_pending_inactive_ck CHECK (((account_lifecycle_state <> 'deletion_pending'::text) OR (NOT active))),
    CONSTRAINT users_subscription_validity_order_ck CHECK (((subscription_valid_from IS NULL) OR (subscription_valid_until IS NULL) OR (subscription_valid_until >= subscription_valid_from)))
);


--
-- Name: COLUMN users.account_lifecycle_state; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.users.account_lifecycle_state IS 'Account lifecycle state; does not replace users.active or subscription/plan state.';


--
-- Name: COLUMN users.account_lifecycle_changed_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.users.account_lifecycle_changed_at IS 'Time of the latest explicit lifecycle transition; NULL for users without a recorded transition.';


--
-- Name: xworkmate_profiles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.xworkmate_profiles (
    id text NOT NULL,
    tenant_id text NOT NULL,
    user_id text DEFAULT ''::text NOT NULL,
    scope text NOT NULL,
    openclaw_url text DEFAULT ''::text NOT NULL,
    openclaw_origin text DEFAULT ''::text NOT NULL,
    vault_url text DEFAULT ''::text NOT NULL,
    vault_namespace text DEFAULT ''::text NOT NULL,
    vault_secret_path text DEFAULT ''::text NOT NULL,
    vault_secret_key text DEFAULT ''::text NOT NULL,
    secret_locators text DEFAULT '[]'::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);


--
-- Name: referral_campaign_revisions revision; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_campaign_revisions ALTER COLUMN revision SET DEFAULT nextval('public.referral_campaign_revisions_revision_seq'::regclass);


--
-- Name: sandbox_bindings id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sandbox_bindings ALTER COLUMN id SET DEFAULT nextval('public.sandbox_bindings_id_seq'::regclass);


--
-- Name: account_billing_profiles account_billing_profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_billing_profiles
    ADD CONSTRAINT account_billing_profiles_pkey PRIMARY KEY (account_uuid);


--
-- Name: account_lifecycle_events account_lifecycle_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_lifecycle_events
    ADD CONSTRAINT account_lifecycle_events_pkey PRIMARY KEY (transition_id);


--
-- Name: account_policy_snapshots account_policy_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_policy_snapshots
    ADD CONSTRAINT account_policy_snapshots_pkey PRIMARY KEY (account_uuid);


--
-- Name: account_quota_states account_quota_states_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_quota_states
    ADD CONSTRAINT account_quota_states_pkey PRIMARY KEY (account_uuid);


--
-- Name: admin_settings admin_settings_module_role_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_settings
    ADD CONSTRAINT admin_settings_module_role_uk UNIQUE (module_key, role);


--
-- Name: admin_settings admin_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_settings
    ADD CONSTRAINT admin_settings_pkey PRIMARY KEY (uuid);


--
-- Name: ads_provider_settings ads_provider_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ads_provider_settings
    ADD CONSTRAINT ads_provider_settings_pkey PRIMARY KEY (id);


--
-- Name: agents agents_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_pkey PRIMARY KEY (id);


--
-- Name: audit_logs audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (uuid);


--
-- Name: billing_ledger billing_ledger_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.billing_ledger
    ADD CONSTRAINT billing_ledger_pkey PRIMARY KEY (id);


--
-- Name: billing_plans billing_plans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.billing_plans
    ADD CONSTRAINT billing_plans_pkey PRIMARY KEY (plan_id);


--
-- Name: billing_plans billing_plans_stripe_price_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.billing_plans
    ADD CONSTRAINT billing_plans_stripe_price_id_key UNIQUE (stripe_price_id);


--
-- Name: billing_source_sync_state billing_source_sync_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.billing_source_sync_state
    ADD CONSTRAINT billing_source_sync_state_pkey PRIMARY KEY (source_id);


--
-- Name: bridge_credentials bridge_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bridge_credentials
    ADD CONSTRAINT bridge_credentials_pkey PRIMARY KEY (credential_uuid);


--
-- Name: core_entitlement_decisions core_entitlement_decisions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.core_entitlement_decisions
    ADD CONSTRAINT core_entitlement_decisions_pkey PRIMARY KEY (tenant_id, product_id);


--
-- Name: core_idempotency_keys core_idempotency_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.core_idempotency_keys
    ADD CONSTRAINT core_idempotency_keys_pkey PRIMARY KEY (tenant_id, operation, idempotency_key);


--
-- Name: core_usage_events core_usage_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.core_usage_events
    ADD CONSTRAINT core_usage_events_pkey PRIMARY KEY (tenant_id, product_id, event_id);


--
-- Name: email_blacklist email_blacklist_email_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_blacklist
    ADD CONSTRAINT email_blacklist_email_key UNIQUE (email);


--
-- Name: email_blacklist email_blacklist_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_blacklist
    ADD CONSTRAINT email_blacklist_pkey PRIMARY KEY (uuid);


--
-- Name: email_campaigns email_campaigns_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_campaigns
    ADD CONSTRAINT email_campaigns_pkey PRIMARY KEY (id);


--
-- Name: email_deliveries email_deliveries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_deliveries
    ADD CONSTRAINT email_deliveries_pkey PRIMARY KEY (id);


--
-- Name: email_management_settings email_management_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_management_settings
    ADD CONSTRAINT email_management_settings_pkey PRIMARY KEY (id);


--
-- Name: email_onboarding_steps email_onboarding_steps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_onboarding_steps
    ADD CONSTRAINT email_onboarding_steps_pkey PRIMARY KEY (id);


--
-- Name: email_preference_events email_preference_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_preference_events
    ADD CONSTRAINT email_preference_events_pkey PRIMARY KEY (id);


--
-- Name: email_preference_tokens email_preference_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_preference_tokens
    ADD CONSTRAINT email_preference_tokens_pkey PRIMARY KEY (hash);


--
-- Name: email_preferences email_preferences_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_preferences
    ADD CONSTRAINT email_preferences_pkey PRIMARY KEY (user_id);


--
-- Name: email_recipient_leases email_recipient_leases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_recipient_leases
    ADD CONSTRAINT email_recipient_leases_pkey PRIMARY KEY (user_id);


--
-- Name: email_suppressions email_suppressions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_suppressions
    ADD CONSTRAINT email_suppressions_pkey PRIMARY KEY (email);


--
-- Name: finance_invoices finance_invoices_idempotency_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_invoices
    ADD CONSTRAINT finance_invoices_idempotency_key_key UNIQUE (idempotency_key);


--
-- Name: finance_invoices finance_invoices_payment_contract_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_invoices
    ADD CONSTRAINT finance_invoices_payment_contract_uk UNIQUE (id, account_uuid, amount_minor, currency);


--
-- Name: finance_invoices finance_invoices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_invoices
    ADD CONSTRAINT finance_invoices_pkey PRIMARY KEY (id);


--
-- Name: finance_invoices finance_invoices_provider_external_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_invoices
    ADD CONSTRAINT finance_invoices_provider_external_uk UNIQUE (provider, provider_invoice_id);


--
-- Name: finance_operation_events finance_operation_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_operation_events
    ADD CONSTRAINT finance_operation_events_pkey PRIMARY KEY (id);


--
-- Name: finance_operations finance_operations_idempotency_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_operations
    ADD CONSTRAINT finance_operations_idempotency_key_key UNIQUE (idempotency_key);


--
-- Name: finance_operations finance_operations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_operations
    ADD CONSTRAINT finance_operations_pkey PRIMARY KEY (id);


--
-- Name: finance_operations finance_operations_provider_external_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_operations
    ADD CONSTRAINT finance_operations_provider_external_uk UNIQUE (provider, operation_type, provider_operation_id);


--
-- Name: finance_payments finance_payments_id_currency_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_payments
    ADD CONSTRAINT finance_payments_id_currency_uk UNIQUE (id, currency);


--
-- Name: finance_payments finance_payments_idempotency_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_payments
    ADD CONSTRAINT finance_payments_idempotency_key_key UNIQUE (idempotency_key);


--
-- Name: finance_payments finance_payments_invoice_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_payments
    ADD CONSTRAINT finance_payments_invoice_uk UNIQUE (invoice_id);


--
-- Name: finance_payments finance_payments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_payments
    ADD CONSTRAINT finance_payments_pkey PRIMARY KEY (id);


--
-- Name: finance_payments finance_payments_provider_external_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_payments
    ADD CONSTRAINT finance_payments_provider_external_uk UNIQUE (provider, provider_payment_id);


--
-- Name: finance_refunds finance_refunds_idempotency_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_refunds
    ADD CONSTRAINT finance_refunds_idempotency_key_key UNIQUE (idempotency_key);


--
-- Name: finance_refunds finance_refunds_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_refunds
    ADD CONSTRAINT finance_refunds_pkey PRIMARY KEY (id);


--
-- Name: finance_refunds finance_refunds_provider_external_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_refunds
    ADD CONSTRAINT finance_refunds_provider_external_uk UNIQUE (provider, provider_refund_id);


--
-- Name: homepage_video_settings homepage_video_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.homepage_video_settings
    ADD CONSTRAINT homepage_video_settings_pkey PRIMARY KEY (uuid);


--
-- Name: identities identities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identities
    ADD CONSTRAINT identities_pkey PRIMARY KEY (uuid);


--
-- Name: identities identities_provider_external_id_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identities
    ADD CONSTRAINT identities_provider_external_id_uk UNIQUE (provider, external_id);


--
-- Name: mfa_recovery_codes mfa_recovery_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mfa_recovery_codes
    ADD CONSTRAINT mfa_recovery_codes_pkey PRIMARY KEY (id);


--
-- Name: mfa_reset_requests mfa_reset_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mfa_reset_requests
    ADD CONSTRAINT mfa_reset_requests_pkey PRIMARY KEY (id);


--
-- Name: network_team_members network_team_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_team_members
    ADD CONSTRAINT network_team_members_pkey PRIMARY KEY (user_uuid);


--
-- Name: network_teams network_teams_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_teams
    ADD CONSTRAINT network_teams_pkey PRIMARY KEY (id);


--
-- Name: node_health_snapshots node_health_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.node_health_snapshots
    ADD CONSTRAINT node_health_snapshots_pkey PRIMARY KEY (node_id);


--
-- Name: nodes nodes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes
    ADD CONSTRAINT nodes_pkey PRIMARY KEY (uuid);


--
-- Name: oauth_exchange_codes oauth_exchange_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_exchange_codes
    ADD CONSTRAINT oauth_exchange_codes_pkey PRIMARY KEY (code);


--
-- Name: overlay_config_acks overlay_config_acks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_config_acks
    ADD CONSTRAINT overlay_config_acks_pkey PRIMARY KEY (user_uuid, device_id);


--
-- Name: overlay_device_credentials overlay_device_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_device_credentials
    ADD CONSTRAINT overlay_device_credentials_pkey PRIMARY KEY (id);


--
-- Name: overlay_device_telemetry overlay_device_telemetry_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_device_telemetry
    ADD CONSTRAINT overlay_device_telemetry_pkey PRIMARY KEY (network_id, device_id);


--
-- Name: overlay_devices overlay_devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_devices
    ADD CONSTRAINT overlay_devices_pkey PRIMARY KEY (user_uuid, id);


--
-- Name: overlay_enrollment_sessions overlay_enrollment_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_enrollment_sessions
    ADD CONSTRAINT overlay_enrollment_sessions_pkey PRIMARY KEY (id);


--
-- Name: overlay_invites overlay_invites_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_invites
    ADD CONSTRAINT overlay_invites_pkey PRIMARY KEY (id);


--
-- Name: overlay_network_members overlay_network_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_network_members
    ADD CONSTRAINT overlay_network_members_pkey PRIMARY KEY (id);


--
-- Name: overlay_networks overlay_networks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_networks
    ADD CONSTRAINT overlay_networks_pkey PRIMARY KEY (id);


--
-- Name: overlay_nodes overlay_nodes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_nodes
    ADD CONSTRAINT overlay_nodes_pkey PRIMARY KEY (id);


--
-- Name: overlay_registrations overlay_registrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_registrations
    ADD CONSTRAINT overlay_registrations_pkey PRIMARY KEY (id);


--
-- Name: overlay_signed_config_acks overlay_signed_config_acks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_signed_config_acks
    ADD CONSTRAINT overlay_signed_config_acks_pkey PRIMARY KEY (id);


--
-- Name: password_recovery_challenges password_recovery_challenges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.password_recovery_challenges
    ADD CONSTRAINT password_recovery_challenges_pkey PRIMARY KEY (id);


--
-- Name: rbac_permissions rbac_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rbac_permissions
    ADD CONSTRAINT rbac_permissions_pkey PRIMARY KEY (permission_key);


--
-- Name: rbac_role_permissions rbac_role_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rbac_role_permissions
    ADD CONSTRAINT rbac_role_permissions_pkey PRIMARY KEY (role_key, permission_key);


--
-- Name: rbac_roles rbac_roles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rbac_roles
    ADD CONSTRAINT rbac_roles_pkey PRIMARY KEY (role_key);


--
-- Name: referral_campaign_revisions referral_campaign_revisions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_campaign_revisions
    ADD CONSTRAINT referral_campaign_revisions_pkey PRIMARY KEY (revision);


--
-- Name: referral_codes referral_codes_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_codes
    ADD CONSTRAINT referral_codes_code_key UNIQUE (code);


--
-- Name: referral_codes referral_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_codes
    ADD CONSTRAINT referral_codes_pkey PRIMARY KEY (user_uuid);


--
-- Name: referral_payment_risks referral_payment_risks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_payment_risks
    ADD CONSTRAINT referral_payment_risks_pkey PRIMARY KEY (source_key);


--
-- Name: referral_reward_campaign_snapshots referral_reward_campaign_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_campaign_snapshots
    ADD CONSTRAINT referral_reward_campaign_snapshots_pkey PRIMARY KEY (reward_id);


--
-- Name: referral_reward_events referral_reward_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_events
    ADD CONSTRAINT referral_reward_events_pkey PRIMARY KEY (id);


--
-- Name: referral_reward_events referral_reward_events_reward_type_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_events
    ADD CONSTRAINT referral_reward_events_reward_type_uk UNIQUE (reward_id, event_type);


--
-- Name: referral_reward_events referral_reward_events_source_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_events
    ADD CONSTRAINT referral_reward_events_source_key_key UNIQUE (source_key);


--
-- Name: referral_rewards referral_rewards_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_rewards
    ADD CONSTRAINT referral_rewards_pkey PRIMARY KEY (id);


--
-- Name: referral_rewards referral_rewards_provider_invoice_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_rewards
    ADD CONSTRAINT referral_rewards_provider_invoice_id_key UNIQUE (provider_invoice_id);


--
-- Name: referral_rewards referral_rewards_referral_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_rewards
    ADD CONSTRAINT referral_rewards_referral_id_key UNIQUE (referral_id);


--
-- Name: referral_settlement_items referral_settlement_items_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_settlement_items
    ADD CONSTRAINT referral_settlement_items_pkey PRIMARY KEY (settlement_id, reward_id);


--
-- Name: referral_settlements referral_settlements_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_settlements
    ADD CONSTRAINT referral_settlements_pkey PRIMARY KEY (id);


--
-- Name: referral_verified_invoices referral_verified_invoices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_verified_invoices
    ADD CONSTRAINT referral_verified_invoices_pkey PRIMARY KEY (invoice_id);


--
-- Name: referrals referrals_invitee_uuid_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referrals
    ADD CONSTRAINT referrals_invitee_uuid_key UNIQUE (invitee_uuid);


--
-- Name: referrals referrals_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referrals
    ADD CONSTRAINT referrals_pkey PRIMARY KEY (id);


--
-- Name: sandbox_bindings sandbox_bindings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sandbox_bindings
    ADD CONSTRAINT sandbox_bindings_pkey PRIMARY KEY (id);


--
-- Name: sandbox_trials sandbox_trials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sandbox_trials
    ADD CONSTRAINT sandbox_trials_pkey PRIMARY KEY (user_id);


--
-- Name: scheduler_decisions scheduler_decisions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduler_decisions
    ADD CONSTRAINT scheduler_decisions_pkey PRIMARY KEY (id);


--
-- Name: sessions sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (uuid);


--
-- Name: stripe_webhook_events stripe_webhook_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.stripe_webhook_events
    ADD CONSTRAINT stripe_webhook_events_pkey PRIMARY KEY (event_id);


--
-- Name: subscription_extension_ledger subscription_extension_ledger_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_extension_ledger
    ADD CONSTRAINT subscription_extension_ledger_pkey PRIMARY KEY (id);


--
-- Name: subscription_extension_ledger subscription_extension_ledger_reversal_source_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_extension_ledger
    ADD CONSTRAINT subscription_extension_ledger_reversal_source_key_key UNIQUE (reversal_source_key);


--
-- Name: subscription_extension_ledger subscription_extension_ledger_reward_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_extension_ledger
    ADD CONSTRAINT subscription_extension_ledger_reward_id_key UNIQUE (reward_id);


--
-- Name: subscription_lifecycle_states subscription_lifecycle_states_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_lifecycle_states
    ADD CONSTRAINT subscription_lifecycle_states_pkey PRIMARY KEY (account_uuid);


--
-- Name: subscription_records subscription_records_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_records
    ADD CONSTRAINT subscription_records_pkey PRIMARY KEY (user_uuid);


--
-- Name: subscriptions subscriptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT subscriptions_pkey PRIMARY KEY (uuid);


--
-- Name: subscriptions subscriptions_user_external_uk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT subscriptions_user_external_uk UNIQUE (user_uuid, external_id);


--
-- Name: task_namespaces task_namespaces_account_uuid_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_namespaces
    ADD CONSTRAINT task_namespaces_account_uuid_slug_key UNIQUE (account_uuid, slug);


--
-- Name: task_namespaces task_namespaces_max_active_runs_mvp_ck; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.task_namespaces
    ADD CONSTRAINT task_namespaces_max_active_runs_mvp_ck CHECK (((max_active_runs > 0) AND (max_active_runs <= 2))) NOT VALID;


--
-- Name: task_namespaces task_namespaces_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_namespaces
    ADD CONSTRAINT task_namespaces_pkey PRIMARY KEY (id);


--
-- Name: task_runs task_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_runs
    ADD CONSTRAINT task_runs_pkey PRIMARY KEY (id);


--
-- Name: task_session_events task_session_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_session_events
    ADD CONSTRAINT task_session_events_pkey PRIMARY KEY (session_id, seq);


--
-- Name: task_sessions task_sessions_context_summary_size_ck; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.task_sessions
    ADD CONSTRAINT task_sessions_context_summary_size_ck CHECK ((octet_length((context_summary)::text) <= 131072)) NOT VALID;


--
-- Name: task_sessions task_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_sessions
    ADD CONSTRAINT task_sessions_pkey PRIMARY KEY (id);


--
-- Name: team_agent_enrollments team_agent_enrollments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.team_agent_enrollments
    ADD CONSTRAINT team_agent_enrollments_pkey PRIMARY KEY (agent_id);


--
-- Name: tenant_domains tenant_domains_domain_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_domains
    ADD CONSTRAINT tenant_domains_domain_key UNIQUE (domain);


--
-- Name: tenant_domains tenant_domains_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_domains
    ADD CONSTRAINT tenant_domains_pkey PRIMARY KEY (id);


--
-- Name: tenant_memberships tenant_memberships_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_memberships
    ADD CONSTRAINT tenant_memberships_pkey PRIMARY KEY (tenant_id, user_id);


--
-- Name: tenants tenants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_pkey PRIMARY KEY (id);


--
-- Name: traffic_minute_buckets traffic_minute_buckets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_minute_buckets
    ADD CONSTRAINT traffic_minute_buckets_pkey PRIMARY KEY (bucket_start, node_id, account_uuid, region, line_code);


--
-- Name: traffic_stat_checkpoints traffic_stat_checkpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_stat_checkpoints
    ADD CONSTRAINT traffic_stat_checkpoints_pkey PRIMARY KEY (node_id, account_uuid);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (uuid);


--
-- Name: xworkmate_profiles xworkmate_profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.xworkmate_profiles
    ADD CONSTRAINT xworkmate_profiles_pkey PRIMARY KEY (id);


--
-- Name: account_lifecycle_events_actor_time_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX account_lifecycle_events_actor_time_idx ON public.account_lifecycle_events USING btree (actor_type, actor_ref, occurred_at DESC);


--
-- Name: account_lifecycle_events_user_request_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX account_lifecycle_events_user_request_uk ON public.account_lifecycle_events USING btree (user_uuid, request_id) WHERE (request_id IS NOT NULL);


--
-- Name: account_lifecycle_events_user_time_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX account_lifecycle_events_user_time_idx ON public.account_lifecycle_events USING btree (user_uuid, occurred_at DESC);


--
-- Name: bridge_credentials_active_user_tenant_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX bridge_credentials_active_user_tenant_uk ON public.bridge_credentials USING btree (user_uuid, tenant_id) WHERE (status = 'active'::text);


--
-- Name: bridge_credentials_user_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX bridge_credentials_user_tenant_idx ON public.bridge_credentials USING btree (user_uuid, tenant_id, status);


--
-- Name: finance_invoices_account_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_invoices_account_created_idx ON public.finance_invoices USING btree (account_uuid, created_at DESC);


--
-- Name: finance_invoices_subscription_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_invoices_subscription_created_idx ON public.finance_invoices USING btree (subscription_uuid, created_at DESC) WHERE (subscription_uuid IS NOT NULL);


--
-- Name: finance_operation_events_operation_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_operation_events_operation_idx ON public.finance_operation_events USING btree (operation_id, id);


--
-- Name: finance_operations_reconcile_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_operations_reconcile_idx ON public.finance_operations USING btree (status, next_attempt_at, updated_at) WHERE (status = ANY (ARRAY['pending'::text, 'failed'::text, 'reconcile_needed'::text]));


--
-- Name: finance_payments_account_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_payments_account_created_idx ON public.finance_payments USING btree (account_uuid, created_at DESC);


--
-- Name: finance_payments_invoice_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_payments_invoice_created_idx ON public.finance_payments USING btree (invoice_id, created_at DESC);


--
-- Name: finance_refunds_payment_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX finance_refunds_payment_created_idx ON public.finance_refunds USING btree (payment_id, created_at DESC);


--
-- Name: idx_admin_settings_module_role; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_admin_settings_module_role ON public.admin_settings USING btree (module_key, role);


--
-- Name: idx_admin_settings_version; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_settings_version ON public.admin_settings USING btree (version);


--
-- Name: idx_audit_logs_action_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_logs_action_created_at ON public.audit_logs USING btree (action, created_at DESC);


--
-- Name: idx_audit_logs_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_logs_created_at ON public.audit_logs USING btree (created_at DESC);


--
-- Name: idx_audit_logs_monthly_reset_target; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_logs_monthly_reset_target ON public.audit_logs USING btree (((details ->> 'target_uuid'::text)), created_at DESC) WHERE (action = 'admin.monthly_usage.reset'::text);


--
-- Name: idx_audit_logs_tenant_occurred_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_logs_tenant_occurred_uuid ON public.audit_logs USING btree (tenant_id, occurred_at DESC, uuid DESC) WHERE (tenant_id IS NOT NULL);


--
-- Name: idx_billing_ledger_account_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_billing_ledger_account_created ON public.billing_ledger USING btree (account_uuid, created_at DESC);


--
-- Name: idx_billing_ledger_created_brin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_billing_ledger_created_brin ON public.billing_ledger USING brin (created_at);


--
-- Name: idx_billing_ledger_wallet_usd_account; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_billing_ledger_wallet_usd_account ON public.billing_ledger USING btree (account_uuid) INCLUDE (amount_delta) WHERE (entry_type = 'wallet_usd'::text);


--
-- Name: idx_core_idempotency_keys_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_core_idempotency_keys_created_at ON public.core_idempotency_keys USING btree (created_at DESC);


--
-- Name: idx_core_usage_events_tenant_occurred_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_core_usage_events_tenant_occurred_at ON public.core_usage_events USING btree (tenant_id, occurred_at DESC);


--
-- Name: idx_email_campaigns_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_campaigns_status ON public.email_campaigns USING btree (status);


--
-- Name: idx_email_deliveries_campaign_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_deliveries_campaign_id ON public.email_deliveries USING btree (campaign_id);


--
-- Name: idx_email_deliveries_dedupe_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_email_deliveries_dedupe_key ON public.email_deliveries USING btree (dedupe_key);


--
-- Name: idx_email_deliveries_due_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_deliveries_due_at ON public.email_deliveries USING btree (due_at);


--
-- Name: idx_email_deliveries_sent_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_deliveries_sent_at ON public.email_deliveries USING btree (sent_at);


--
-- Name: idx_email_deliveries_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_deliveries_status ON public.email_deliveries USING btree (status);


--
-- Name: idx_email_deliveries_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_deliveries_user_id ON public.email_deliveries USING btree (user_id);


--
-- Name: idx_email_delivery_identity; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_email_delivery_identity ON public.email_deliveries USING btree (campaign_id, step_id, user_id);


--
-- Name: idx_email_preference_events_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_preference_events_user_id ON public.email_preference_events USING btree (user_id);


--
-- Name: idx_email_preference_tokens_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_preference_tokens_expires_at ON public.email_preference_tokens USING btree (expires_at);


--
-- Name: idx_email_preference_tokens_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_preference_tokens_user_id ON public.email_preference_tokens USING btree (user_id);


--
-- Name: idx_homepage_video_domain_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_homepage_video_domain_key ON public.homepage_video_settings USING btree (domain_key);


--
-- Name: idx_identities_user_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_identities_user_uuid ON public.identities USING btree (user_uuid);


--
-- Name: idx_node_health_snapshots_sampled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_node_health_snapshots_sampled ON public.node_health_snapshots USING btree (sampled_at DESC);


--
-- Name: idx_nodes_available; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_nodes_available ON public.nodes USING btree (available);


--
-- Name: idx_oauth_exchange_codes_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_oauth_exchange_codes_expires_at ON public.oauth_exchange_codes USING btree (expires_at);


--
-- Name: idx_overlay_device_credentials_credential_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_device_credentials_credential_id ON public.overlay_device_credentials USING btree (credential_id);


--
-- Name: idx_overlay_device_credentials_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_device_credentials_device_id ON public.overlay_device_credentials USING btree (device_id);


--
-- Name: idx_overlay_device_credentials_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_device_credentials_expires_at ON public.overlay_device_credentials USING btree (expires_at);


--
-- Name: idx_overlay_device_credentials_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_device_credentials_token_hash ON public.overlay_device_credentials USING btree (token_hash);


--
-- Name: idx_overlay_device_telemetry_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_device_telemetry_role ON public.overlay_device_telemetry USING btree (role);


--
-- Name: idx_overlay_devices_network_address; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_devices_network_address ON public.overlay_devices USING btree (network_id, wireguard_address);


--
-- Name: idx_overlay_devices_network_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_devices_network_id ON public.overlay_devices USING btree (network_id);


--
-- Name: idx_overlay_devices_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_devices_role ON public.overlay_devices USING btree (role);


--
-- Name: idx_overlay_devices_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_devices_status ON public.overlay_devices USING btree (status);


--
-- Name: idx_overlay_devices_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_devices_user_id ON public.overlay_devices USING btree (user_id);


--
-- Name: idx_overlay_enrollment_sessions_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_enrollment_sessions_device_id ON public.overlay_enrollment_sessions USING btree (device_id);


--
-- Name: idx_overlay_enrollment_sessions_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_enrollment_sessions_expires_at ON public.overlay_enrollment_sessions USING btree (expires_at);


--
-- Name: idx_overlay_enrollment_sessions_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_enrollment_sessions_token_hash ON public.overlay_enrollment_sessions USING btree (token_hash);


--
-- Name: idx_overlay_invites_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_invites_expires_at ON public.overlay_invites USING btree (expires_at);


--
-- Name: idx_overlay_invites_network_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_invites_network_id ON public.overlay_invites USING btree (network_id);


--
-- Name: idx_overlay_invites_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_invites_token_hash ON public.overlay_invites USING btree (token_hash);


--
-- Name: idx_overlay_network_member; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_network_member ON public.overlay_network_members USING btree (network_id, user_id);


--
-- Name: idx_overlay_networks_owner_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_networks_owner_user_id ON public.overlay_networks USING btree (owner_user_id);


--
-- Name: idx_overlay_nodes_network; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_nodes_network ON public.overlay_nodes USING btree (network_id);


--
-- Name: idx_overlay_registrations_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_created_at ON public.overlay_registrations USING btree (created_at);


--
-- Name: idx_overlay_registrations_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_device_id ON public.overlay_registrations USING btree (device_id);


--
-- Name: idx_overlay_registrations_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_expires_at ON public.overlay_registrations USING btree (expires_at);


--
-- Name: idx_overlay_registrations_network_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_network_id ON public.overlay_registrations USING btree (network_id);


--
-- Name: idx_overlay_registrations_owner_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_owner_user_id ON public.overlay_registrations USING btree (owner_user_id);


--
-- Name: idx_overlay_registrations_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_status ON public.overlay_registrations USING btree (status);


--
-- Name: idx_overlay_registrations_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_overlay_registrations_token_hash ON public.overlay_registrations USING btree (token_hash);


--
-- Name: idx_overlay_registrations_wire_guard_public_key_fingerprint; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_registrations_wire_guard_public_key_fingerprint ON public.overlay_registrations USING btree (wireguard_public_key_fingerprint);


--
-- Name: idx_overlay_signed_config_acks_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_signed_config_acks_device_id ON public.overlay_signed_config_acks USING btree (device_id);


--
-- Name: idx_overlay_signed_config_acks_network_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_overlay_signed_config_acks_network_id ON public.overlay_signed_config_acks USING btree (network_id);


--
-- Name: idx_referral_reward_campaign_snapshots_campaign_revision; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_referral_reward_campaign_snapshots_campaign_revision ON public.referral_reward_campaign_snapshots USING btree (campaign_revision);


--
-- Name: idx_referral_rewards_invitee_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_referral_rewards_invitee_uuid ON public.referral_rewards USING btree (invitee_uuid);


--
-- Name: idx_referrals_referral_code; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_referrals_referral_code ON public.referrals USING btree (referral_code);


--
-- Name: idx_sandbox_bindings_agent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_sandbox_bindings_agent_id ON public.sandbox_bindings USING btree (agent_id);


--
-- Name: idx_sandbox_trials_active_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_sandbox_trials_active_expires ON public.sandbox_trials USING btree (expires_at) WHERE (status = 'active'::text);


--
-- Name: idx_scheduler_decisions_account_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_scheduler_decisions_account_uuid ON public.scheduler_decisions USING btree (account_uuid);


--
-- Name: idx_scheduler_decisions_generated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_scheduler_decisions_generated ON public.scheduler_decisions USING btree (generated_at DESC);


--
-- Name: idx_sessions_user_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_sessions_user_uuid ON public.sessions USING btree (user_uuid);


--
-- Name: idx_subscription_extension_ledger_subscription_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_subscription_extension_ledger_subscription_uuid ON public.subscription_extension_ledger USING btree (subscription_uuid);


--
-- Name: idx_subscription_lifecycle_states_operation_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_subscription_lifecycle_states_operation_id ON public.subscription_lifecycle_states USING btree (operation_id);


--
-- Name: idx_subscriptions_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_subscriptions_status ON public.subscriptions USING btree (status);


--
-- Name: idx_subscriptions_user_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_subscriptions_user_uuid ON public.subscriptions USING btree (user_uuid);


--
-- Name: idx_task_namespaces_personal; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_task_namespaces_personal ON public.task_namespaces USING btree (account_uuid) WHERE (slug = 'personal'::text);


--
-- Name: idx_task_runs_claimable; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_task_runs_claimable ON public.task_runs USING btree (account_uuid, state, not_before, priority DESC, created_at);


--
-- Name: idx_task_runs_client_request; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_task_runs_client_request ON public.task_runs USING btree (session_id, client_request_id) WHERE (client_request_id <> ''::text);


--
-- Name: idx_task_runs_namespace_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_task_runs_namespace_state ON public.task_runs USING btree (namespace_id, state, updated_at DESC);


--
-- Name: idx_task_runs_session_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_task_runs_session_id ON public.task_runs USING btree (session_id);


--
-- Name: idx_task_session_events_client_request; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_task_session_events_client_request ON public.task_session_events USING btree (session_id, client_request_id) WHERE (client_request_id <> ''::text);


--
-- Name: idx_task_session_events_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_task_session_events_created ON public.task_session_events USING btree (session_id, created_at DESC);


--
-- Name: idx_task_sessions_account_uuid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_task_sessions_account_uuid ON public.task_sessions USING btree (account_uuid);


--
-- Name: idx_task_sessions_namespace_updated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_task_sessions_namespace_updated ON public.task_sessions USING btree (namespace_id, updated_at DESC);


--
-- Name: idx_tenant_domains_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_tenant_domains_status ON public.tenant_domains USING btree (status);


--
-- Name: idx_tenant_domains_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_tenant_domains_tenant_id ON public.tenant_domains USING btree (tenant_id);


--
-- Name: idx_tenant_memberships_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_tenant_memberships_role ON public.tenant_memberships USING btree (role);


--
-- Name: idx_tenants_edition; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_tenants_edition ON public.tenants USING btree (edition);


--
-- Name: idx_traffic_minute_buckets_account_bucket; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_traffic_minute_buckets_account_bucket ON public.traffic_minute_buckets USING btree (account_uuid, bucket_start DESC);


--
-- Name: idx_traffic_minute_buckets_account_summary; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_traffic_minute_buckets_account_summary ON public.traffic_minute_buckets USING btree (account_uuid) INCLUDE (node_id, routing_pool, uplink_bytes, downlink_bytes, total_bytes, bucket_start);


--
-- Name: idx_xworkmate_profiles_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_xworkmate_profiles_scope ON public.xworkmate_profiles USING btree (tenant_id, user_id, scope);


--
-- Name: mfa_recovery_codes_active_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX mfa_recovery_codes_active_user_idx ON public.mfa_recovery_codes USING btree (user_uuid, batch_uuid, created_at) WHERE ((consumed_at IS NULL) AND (revoked_at IS NULL));


--
-- Name: mfa_recovery_codes_expiry_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX mfa_recovery_codes_expiry_idx ON public.mfa_recovery_codes USING btree (expires_at) WHERE ((consumed_at IS NULL) AND (revoked_at IS NULL));


--
-- Name: mfa_reset_active_user; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX mfa_reset_active_user ON public.mfa_reset_requests USING btree (user_uuid) WHERE (status = ANY (ARRAY['pending_email'::text, 'pending_review'::text]));


--
-- Name: mfa_reset_review_queue; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX mfa_reset_review_queue ON public.mfa_reset_requests USING btree (status, created_at);


--
-- Name: network_team_members_team_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX network_team_members_team_idx ON public.network_team_members USING btree (team_id);


--
-- Name: overlay_registrations_identity_pending_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX overlay_registrations_identity_pending_idx ON public.overlay_registrations USING btree (network_id, device_id, wireguard_public_key_fingerprint, status, expires_at);


--
-- Name: overlay_registrations_network_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX overlay_registrations_network_created_idx ON public.overlay_registrations USING btree (network_id, created_at);


--
-- Name: overlay_registrations_network_pending_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX overlay_registrations_network_pending_idx ON public.overlay_registrations USING btree (network_id, status, expires_at);


--
-- Name: overlay_registrations_owner_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX overlay_registrations_owner_created_idx ON public.overlay_registrations USING btree (owner_user_id, created_at DESC);


--
-- Name: password_recovery_active_user_kind_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX password_recovery_active_user_kind_uk ON public.password_recovery_challenges USING btree (user_uuid, challenge_kind) WHERE ((consumed_at IS NULL) AND (invalidated_at IS NULL));


--
-- Name: password_recovery_code_email_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX password_recovery_code_email_created_idx ON public.password_recovery_challenges USING btree (lower(email_snapshot), created_at DESC) WHERE ((challenge_kind = 'code'::text) AND (consumed_at IS NULL) AND (invalidated_at IS NULL));


--
-- Name: password_recovery_expiry_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX password_recovery_expiry_idx ON public.password_recovery_challenges USING btree (expires_at) WHERE ((consumed_at IS NULL) AND (invalidated_at IS NULL));


--
-- Name: referral_campaign_effective_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX referral_campaign_effective_idx ON public.referral_campaign_revisions USING btree (effective_at DESC, revision DESC);


--
-- Name: referral_payment_risks_invoice_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX referral_payment_risks_invoice_idx ON public.referral_payment_risks USING btree (provider_invoice_id, occurred_at DESC);


--
-- Name: referral_rewards_referrer_eligible_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX referral_rewards_referrer_eligible_idx ON public.referral_rewards USING btree (referrer_uuid, currency, eligible_at) WHERE (status = ANY (ARRAY['pending'::text, 'eligible'::text]));


--
-- Name: referral_settlements_owner_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX referral_settlements_owner_idx ON public.referral_settlements USING btree (referrer_uuid, requested_at DESC);


--
-- Name: referral_settlements_payout_ref_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX referral_settlements_payout_ref_uk ON public.referral_settlements USING btree (payout_reference) WHERE ((status = 'paid'::text) AND (payout_reference <> ''::text));


--
-- Name: referrals_referrer_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX referrals_referrer_created_idx ON public.referrals USING btree (referrer_uuid, created_at DESC);


--
-- Name: sessions_token_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX sessions_token_uk ON public.sessions USING btree (token);


--
-- Name: stripe_webhook_events_received_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX stripe_webhook_events_received_at_idx ON public.stripe_webhook_events USING btree (received_at DESC);


--
-- Name: subscription_extension_owner_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX subscription_extension_owner_idx ON public.subscription_extension_ledger USING btree (user_uuid, created_at DESC);


--
-- Name: subscription_lifecycle_due_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX subscription_lifecycle_due_idx ON public.subscription_lifecycle_states USING btree (effective_at) WHERE (effective_at IS NOT NULL);


--
-- Name: subscription_records_validity_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX subscription_records_validity_idx ON public.subscription_records USING btree (valid_until);


--
-- Name: uq_audit_logs_tenant_event_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_audit_logs_tenant_event_id ON public.audit_logs USING btree (tenant_id, event_id) WHERE ((tenant_id IS NOT NULL) AND (event_id IS NOT NULL));


--
-- Name: users_account_lifecycle_worklist_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX users_account_lifecycle_worklist_idx ON public.users USING btree (account_lifecycle_state, account_lifecycle_changed_at, uuid) WHERE (account_lifecycle_state <> 'active'::text);


--
-- Name: users_email_lower_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_email_lower_uk ON public.users USING btree (lower(email)) WHERE (email IS NOT NULL);


--
-- Name: users_username_lower_uk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_username_lower_uk ON public.users USING btree (lower(username));


--
-- Name: account_lifecycle_events account_lifecycle_events_immutable_trg; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER account_lifecycle_events_immutable_trg BEFORE DELETE OR UPDATE ON public.account_lifecycle_events FOR EACH ROW EXECUTE FUNCTION public.reject_account_lifecycle_event_mutation();


--
-- Name: account_lifecycle_events account_lifecycle_events_no_truncate_trg; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER account_lifecycle_events_no_truncate_trg BEFORE TRUNCATE ON public.account_lifecycle_events FOR EACH STATEMENT EXECUTE FUNCTION public.reject_account_lifecycle_event_mutation();


--
-- Name: bridge_credentials bridge_credentials_deletion_pending_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER bridge_credentials_deletion_pending_lock BEFORE INSERT OR UPDATE OF user_uuid, status, token_hash ON public.bridge_credentials FOR EACH ROW EXECUTE FUNCTION public.guard_pending_account_credentials();


--
-- Name: finance_invoices finance_invoice_subscription_owner; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_invoice_subscription_owner BEFORE INSERT ON public.finance_invoices FOR EACH ROW EXECUTE FUNCTION public.validate_finance_invoice_subscription();


--
-- Name: finance_invoices finance_invoices_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_invoices_append_only BEFORE DELETE OR UPDATE ON public.finance_invoices FOR EACH ROW EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_invoices finance_invoices_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_invoices_no_truncate BEFORE TRUNCATE ON public.finance_invoices FOR EACH STATEMENT EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_operation_events finance_operation_events_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_operation_events_append_only BEFORE DELETE OR UPDATE ON public.finance_operation_events FOR EACH ROW EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_operation_events finance_operation_events_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_operation_events_no_truncate BEFORE TRUNCATE ON public.finance_operation_events FOR EACH STATEMENT EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_operations finance_operations_no_delete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_operations_no_delete BEFORE DELETE ON public.finance_operations FOR EACH ROW EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_operations finance_operations_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_operations_no_truncate BEFORE TRUNCATE ON public.finance_operations FOR EACH STATEMENT EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_payments finance_payments_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_payments_append_only BEFORE DELETE OR UPDATE ON public.finance_payments FOR EACH ROW EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_payments finance_payments_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_payments_no_truncate BEFORE TRUNCATE ON public.finance_payments FOR EACH STATEMENT EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_refunds finance_refunds_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_refunds_append_only BEFORE DELETE OR UPDATE ON public.finance_refunds FOR EACH ROW EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: finance_refunds finance_refunds_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER finance_refunds_no_truncate BEFORE TRUNCATE ON public.finance_refunds FOR EACH STATEMENT EXECUTE FUNCTION public.reject_finance_fact_mutation();


--
-- Name: account_quota_states keep_operator_proxy_pause; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER keep_operator_proxy_pause BEFORE INSERT OR UPDATE ON public.account_quota_states FOR EACH ROW EXECUTE FUNCTION public.keep_operator_proxy_pause();


--
-- Name: referral_campaign_revisions referral_campaign_revisions_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER referral_campaign_revisions_append_only BEFORE DELETE OR UPDATE ON public.referral_campaign_revisions FOR EACH ROW EXECUTE FUNCTION public.reject_referral_campaign_mutation();


--
-- Name: referral_reward_campaign_snapshots referral_campaign_snapshots_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER referral_campaign_snapshots_append_only BEFORE DELETE OR UPDATE ON public.referral_reward_campaign_snapshots FOR EACH ROW EXECUTE FUNCTION public.reject_referral_campaign_mutation();


--
-- Name: referral_rewards referral_reward_campaign_snapshot; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER referral_reward_campaign_snapshot AFTER INSERT ON public.referral_rewards FOR EACH ROW EXECUTE FUNCTION public.snapshot_referral_campaign();


--
-- Name: referral_verified_invoices referral_verified_invoices_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER referral_verified_invoices_append_only BEFORE DELETE OR UPDATE ON public.referral_verified_invoices FOR EACH ROW EXECUTE FUNCTION public.reject_referral_campaign_mutation();


--
-- Name: sessions sessions_deletion_pending_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER sessions_deletion_pending_lock BEFORE INSERT OR UPDATE OF user_uuid ON public.sessions FOR EACH ROW EXECUTE FUNCTION public.guard_pending_account_credentials();


--
-- Name: admin_settings trg_admin_settings_bump_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_admin_settings_bump_version BEFORE UPDATE ON public.admin_settings FOR EACH ROW EXECUTE FUNCTION public.bump_version();


--
-- Name: admin_settings trg_admin_settings_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_admin_settings_set_updated_at BEFORE UPDATE ON public.admin_settings FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: agents trg_agents_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agents_set_updated_at BEFORE UPDATE ON public.agents FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: identities trg_identities_bump_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_identities_bump_version BEFORE UPDATE ON public.identities FOR EACH ROW EXECUTE FUNCTION public.bump_version();


--
-- Name: identities trg_identities_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_identities_set_updated_at BEFORE UPDATE ON public.identities FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: nodes trg_nodes_bump_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_nodes_bump_version BEFORE UPDATE ON public.nodes FOR EACH ROW EXECUTE FUNCTION public.bump_version();


--
-- Name: nodes trg_nodes_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_nodes_set_updated_at BEFORE UPDATE ON public.nodes FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: rbac_permissions trg_rbac_permissions_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_rbac_permissions_set_updated_at BEFORE UPDATE ON public.rbac_permissions FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: rbac_role_permissions trg_rbac_role_permissions_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_rbac_role_permissions_set_updated_at BEFORE UPDATE ON public.rbac_role_permissions FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: rbac_roles trg_rbac_roles_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_rbac_roles_set_updated_at BEFORE UPDATE ON public.rbac_roles FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: sessions trg_sessions_bump_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_sessions_bump_version BEFORE UPDATE ON public.sessions FOR EACH ROW EXECUTE FUNCTION public.bump_version();


--
-- Name: sessions trg_sessions_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_sessions_set_updated_at BEFORE UPDATE ON public.sessions FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: subscriptions trg_subscriptions_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_subscriptions_set_updated_at BEFORE UPDATE ON public.subscriptions FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: users trg_users_bump_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_users_bump_version BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.bump_version();


--
-- Name: users trg_users_set_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_users_set_updated_at BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: users users_deletion_pending_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER users_deletion_pending_lock BEFORE UPDATE OF active, account_lifecycle_state ON public.users FOR EACH ROW EXECUTE FUNCTION public.guard_pending_account_deletion();


--
-- Name: users users_no_delete_trg; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER users_no_delete_trg BEFORE DELETE ON public.users FOR EACH ROW EXECUTE FUNCTION public.reject_user_hard_delete();


--
-- Name: users users_no_truncate_trg; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER users_no_truncate_trg BEFORE TRUNCATE ON public.users FOR EACH STATEMENT EXECUTE FUNCTION public.reject_user_hard_delete();


--
-- Name: account_billing_profiles account_billing_profiles_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_billing_profiles
    ADD CONSTRAINT account_billing_profiles_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: account_lifecycle_events account_lifecycle_events_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_lifecycle_events
    ADD CONSTRAINT account_lifecycle_events_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: account_policy_snapshots account_policy_snapshots_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_policy_snapshots
    ADD CONSTRAINT account_policy_snapshots_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: account_quota_states account_quota_states_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_quota_states
    ADD CONSTRAINT account_quota_states_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: billing_ledger billing_ledger_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.billing_ledger
    ADD CONSTRAINT billing_ledger_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: bridge_credentials bridge_credentials_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bridge_credentials
    ADD CONSTRAINT bridge_credentials_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: bridge_credentials bridge_credentials_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bridge_credentials
    ADD CONSTRAINT bridge_credentials_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: finance_invoices finance_invoices_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_invoices
    ADD CONSTRAINT finance_invoices_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: finance_invoices finance_invoices_subscription_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_invoices
    ADD CONSTRAINT finance_invoices_subscription_uuid_fkey FOREIGN KEY (subscription_uuid) REFERENCES public.subscriptions(uuid) ON DELETE RESTRICT;


--
-- Name: finance_operation_events finance_operation_events_operation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_operation_events
    ADD CONSTRAINT finance_operation_events_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES public.finance_operations(id) ON DELETE RESTRICT;


--
-- Name: finance_payments finance_payments_invoice_contract_fk; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_payments
    ADD CONSTRAINT finance_payments_invoice_contract_fk FOREIGN KEY (invoice_id, account_uuid, amount_minor, currency) REFERENCES public.finance_invoices(id, account_uuid, amount_minor, currency) ON DELETE RESTRICT;


--
-- Name: finance_refunds finance_refunds_payment_currency_fk; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_refunds
    ADD CONSTRAINT finance_refunds_payment_currency_fk FOREIGN KEY (payment_id, currency) REFERENCES public.finance_payments(id, currency) ON DELETE RESTRICT;


--
-- Name: finance_refunds finance_refunds_payment_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.finance_refunds
    ADD CONSTRAINT finance_refunds_payment_id_fkey FOREIGN KEY (payment_id) REFERENCES public.finance_payments(id) ON DELETE RESTRICT;


--
-- Name: identities identities_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identities
    ADD CONSTRAINT identities_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: mfa_recovery_codes mfa_recovery_codes_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mfa_recovery_codes
    ADD CONSTRAINT mfa_recovery_codes_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: mfa_reset_requests mfa_reset_requests_reviewer_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mfa_reset_requests
    ADD CONSTRAINT mfa_reset_requests_reviewer_uuid_fkey FOREIGN KEY (reviewer_uuid) REFERENCES public.users(uuid);


--
-- Name: mfa_reset_requests mfa_reset_requests_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mfa_reset_requests
    ADD CONSTRAINT mfa_reset_requests_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: network_team_members network_team_members_team_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_team_members
    ADD CONSTRAINT network_team_members_team_id_fkey FOREIGN KEY (team_id) REFERENCES public.network_teams(id) ON DELETE RESTRICT;


--
-- Name: network_team_members network_team_members_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_team_members
    ADD CONSTRAINT network_team_members_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: overlay_config_acks overlay_config_acks_user_uuid_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_config_acks
    ADD CONSTRAINT overlay_config_acks_user_uuid_device_id_fkey FOREIGN KEY (user_uuid, device_id) REFERENCES public.overlay_devices(user_uuid, id) ON DELETE CASCADE;


--
-- Name: overlay_config_acks overlay_config_acks_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_config_acks
    ADD CONSTRAINT overlay_config_acks_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: overlay_devices overlay_devices_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.overlay_devices
    ADD CONSTRAINT overlay_devices_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: password_recovery_challenges password_recovery_challenges_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.password_recovery_challenges
    ADD CONSTRAINT password_recovery_challenges_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: rbac_role_permissions rbac_role_permissions_permission_key_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rbac_role_permissions
    ADD CONSTRAINT rbac_role_permissions_permission_key_fkey FOREIGN KEY (permission_key) REFERENCES public.rbac_permissions(permission_key) ON DELETE CASCADE;


--
-- Name: rbac_role_permissions rbac_role_permissions_role_key_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rbac_role_permissions
    ADD CONSTRAINT rbac_role_permissions_role_key_fkey FOREIGN KEY (role_key) REFERENCES public.rbac_roles(role_key) ON DELETE CASCADE;


--
-- Name: referral_campaign_revisions referral_campaign_revisions_actor_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_campaign_revisions
    ADD CONSTRAINT referral_campaign_revisions_actor_uuid_fkey FOREIGN KEY (actor_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_codes referral_codes_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_codes
    ADD CONSTRAINT referral_codes_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_reward_campaign_snapshots referral_reward_campaign_snapshots_campaign_revision_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_campaign_snapshots
    ADD CONSTRAINT referral_reward_campaign_snapshots_campaign_revision_fkey FOREIGN KEY (campaign_revision) REFERENCES public.referral_campaign_revisions(revision) ON DELETE RESTRICT;


--
-- Name: referral_reward_campaign_snapshots referral_reward_campaign_snapshots_reward_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_campaign_snapshots
    ADD CONSTRAINT referral_reward_campaign_snapshots_reward_id_fkey FOREIGN KEY (reward_id) REFERENCES public.referral_rewards(id) ON DELETE RESTRICT;


--
-- Name: referral_reward_events referral_reward_events_actor_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_events
    ADD CONSTRAINT referral_reward_events_actor_uuid_fkey FOREIGN KEY (actor_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_reward_events referral_reward_events_reward_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_reward_events
    ADD CONSTRAINT referral_reward_events_reward_id_fkey FOREIGN KEY (reward_id) REFERENCES public.referral_rewards(id) ON DELETE RESTRICT;


--
-- Name: referral_rewards referral_rewards_invitee_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_rewards
    ADD CONSTRAINT referral_rewards_invitee_uuid_fkey FOREIGN KEY (invitee_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_rewards referral_rewards_referral_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_rewards
    ADD CONSTRAINT referral_rewards_referral_id_fkey FOREIGN KEY (referral_id) REFERENCES public.referrals(id) ON DELETE RESTRICT;


--
-- Name: referral_rewards referral_rewards_referrer_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_rewards
    ADD CONSTRAINT referral_rewards_referrer_uuid_fkey FOREIGN KEY (referrer_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_settlement_items referral_settlement_items_reward_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_settlement_items
    ADD CONSTRAINT referral_settlement_items_reward_id_fkey FOREIGN KEY (reward_id) REFERENCES public.referral_rewards(id) ON DELETE RESTRICT;


--
-- Name: referral_settlement_items referral_settlement_items_settlement_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_settlement_items
    ADD CONSTRAINT referral_settlement_items_settlement_id_fkey FOREIGN KEY (settlement_id) REFERENCES public.referral_settlements(id) ON DELETE RESTRICT;


--
-- Name: referral_settlements referral_settlements_completed_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_settlements
    ADD CONSTRAINT referral_settlements_completed_by_fkey FOREIGN KEY (completed_by) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_settlements referral_settlements_referrer_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_settlements
    ADD CONSTRAINT referral_settlements_referrer_uuid_fkey FOREIGN KEY (referrer_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referral_verified_invoices referral_verified_invoices_invoice_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referral_verified_invoices
    ADD CONSTRAINT referral_verified_invoices_invoice_id_fkey FOREIGN KEY (invoice_id) REFERENCES public.finance_invoices(id) ON DELETE RESTRICT;


--
-- Name: referrals referrals_invitee_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referrals
    ADD CONSTRAINT referrals_invitee_uuid_fkey FOREIGN KEY (invitee_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: referrals referrals_referral_code_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referrals
    ADD CONSTRAINT referrals_referral_code_fkey FOREIGN KEY (referral_code) REFERENCES public.referral_codes(code) ON DELETE RESTRICT;


--
-- Name: referrals referrals_referrer_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.referrals
    ADD CONSTRAINT referrals_referrer_uuid_fkey FOREIGN KEY (referrer_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: sandbox_trials sandbox_trials_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sandbox_trials
    ADD CONSTRAINT sandbox_trials_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: scheduler_decisions scheduler_decisions_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduler_decisions
    ADD CONSTRAINT scheduler_decisions_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: sessions sessions_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: subscription_extension_ledger subscription_extension_ledger_reward_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_extension_ledger
    ADD CONSTRAINT subscription_extension_ledger_reward_id_fkey FOREIGN KEY (reward_id) REFERENCES public.referral_rewards(id) ON DELETE RESTRICT;


--
-- Name: subscription_extension_ledger subscription_extension_ledger_subscription_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_extension_ledger
    ADD CONSTRAINT subscription_extension_ledger_subscription_uuid_fkey FOREIGN KEY (subscription_uuid) REFERENCES public.subscriptions(uuid) ON DELETE RESTRICT;


--
-- Name: subscription_extension_ledger subscription_extension_ledger_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_extension_ledger
    ADD CONSTRAINT subscription_extension_ledger_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE RESTRICT;


--
-- Name: subscription_lifecycle_states subscription_lifecycle_states_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_lifecycle_states
    ADD CONSTRAINT subscription_lifecycle_states_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid);


--
-- Name: subscription_lifecycle_states subscription_lifecycle_states_operation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_lifecycle_states
    ADD CONSTRAINT subscription_lifecycle_states_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES public.finance_operations(id);


--
-- Name: subscription_records subscription_records_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscription_records
    ADD CONSTRAINT subscription_records_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: subscriptions subscriptions_user_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.subscriptions
    ADD CONSTRAINT subscriptions_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: task_namespaces task_namespaces_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_namespaces
    ADD CONSTRAINT task_namespaces_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: task_runs task_runs_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_runs
    ADD CONSTRAINT task_runs_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: task_runs task_runs_namespace_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_runs
    ADD CONSTRAINT task_runs_namespace_id_fkey FOREIGN KEY (namespace_id) REFERENCES public.task_namespaces(id) ON DELETE CASCADE;


--
-- Name: task_runs task_runs_session_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_runs
    ADD CONSTRAINT task_runs_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.task_sessions(id) ON DELETE CASCADE;


--
-- Name: task_session_events task_session_events_session_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_session_events
    ADD CONSTRAINT task_session_events_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.task_sessions(id) ON DELETE CASCADE;


--
-- Name: task_sessions task_sessions_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_sessions
    ADD CONSTRAINT task_sessions_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: task_sessions task_sessions_namespace_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.task_sessions
    ADD CONSTRAINT task_sessions_namespace_id_fkey FOREIGN KEY (namespace_id) REFERENCES public.task_namespaces(id) ON DELETE CASCADE;


--
-- Name: tenant_domains tenant_domains_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_domains
    ADD CONSTRAINT tenant_domains_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_memberships tenant_memberships_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_memberships
    ADD CONSTRAINT tenant_memberships_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: traffic_minute_buckets traffic_minute_buckets_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_minute_buckets
    ADD CONSTRAINT traffic_minute_buckets_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: traffic_stat_checkpoints traffic_stat_checkpoints_account_uuid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_stat_checkpoints
    ADD CONSTRAINT traffic_stat_checkpoints_account_uuid_fkey FOREIGN KEY (account_uuid) REFERENCES public.users(uuid) ON DELETE CASCADE;


--
-- Name: account_lifecycle_events; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.account_lifecycle_events ENABLE ROW LEVEL SECURITY;

--
-- Name: finance_invoices; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.finance_invoices ENABLE ROW LEVEL SECURITY;

--
-- Name: finance_operation_events; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.finance_operation_events ENABLE ROW LEVEL SECURITY;

--
-- Name: finance_operations; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.finance_operations ENABLE ROW LEVEL SECURITY;

--
-- Name: finance_payments; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.finance_payments ENABLE ROW LEVEL SECURITY;

--
-- Name: finance_refunds; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.finance_refunds ENABLE ROW LEVEL SECURITY;

--
-- Name: mfa_recovery_codes; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.mfa_recovery_codes ENABLE ROW LEVEL SECURITY;

--
-- Name: mfa_reset_requests; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.mfa_reset_requests ENABLE ROW LEVEL SECURITY;

--
-- Name: network_team_members; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.network_team_members ENABLE ROW LEVEL SECURITY;

--
-- Name: network_teams; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.network_teams ENABLE ROW LEVEL SECURITY;

--
-- Name: overlay_config_acks; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.overlay_config_acks ENABLE ROW LEVEL SECURITY;

--
-- Name: overlay_nodes; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.overlay_nodes ENABLE ROW LEVEL SECURITY;

--
-- Name: password_recovery_challenges; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.password_recovery_challenges ENABLE ROW LEVEL SECURITY;

--
-- Name: subscription_lifecycle_states; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.subscription_lifecycle_states ENABLE ROW LEVEL SECURITY;

--
-- Name: team_agent_enrollments; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.team_agent_enrollments ENABLE ROW LEVEL SECURITY;

--
-- PostgreSQL database dump complete
--
