-- Persistent singleton configuration for XWorkTech sidebar ads provider settings.

SET lock_timeout = '5s';
SET statement_timeout = '30s';

CREATE TABLE IF NOT EXISTS public.ads_provider_settings (
    id text PRIMARY KEY,
    config_json text NOT NULL,
    version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_by text NOT NULL DEFAULT '',
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    updated_at timestamp with time zone NOT NULL DEFAULT now()
);
