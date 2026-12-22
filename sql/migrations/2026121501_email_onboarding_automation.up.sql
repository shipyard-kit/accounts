BEGIN;

ALTER TABLE public.email_onboarding_steps
    ADD COLUMN IF NOT EXISTS subject_en TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS body_en TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS action_label_en TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS max_age_hours BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS skip_paid_subscribers BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.email_management_settings
    ADD COLUMN IF NOT EXISTS slack_invite_url TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS slack_invite_expires_at TIMESTAMPTZ NULL;

UPDATE public.email_onboarding_steps
SET max_age_hours = CASE id
    WHEN 'hello' THEN 24
    WHEN 'first_steps' THEN 72
    WHEN 'discover_more' THEN 168
    ELSE max_age_hours
END
WHERE max_age_hours = 0;

UPDATE public.email_onboarding_steps
SET skip_paid_subscribers = TRUE,
    enabled = TRUE
WHERE id = 'discover_more';

COMMIT;
