ALTER TABLE IF EXISTS public.xworkmate_profiles
    ADD COLUMN IF NOT EXISTS apisix_url text NOT NULL DEFAULT ''::text;
