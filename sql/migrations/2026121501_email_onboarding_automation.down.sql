BEGIN;

ALTER TABLE public.email_onboarding_steps
    DROP COLUMN IF EXISTS skip_paid_subscribers,
    DROP COLUMN IF EXISTS max_age_hours,
    DROP COLUMN IF EXISTS action_label_en,
    DROP COLUMN IF EXISTS body_en,
    DROP COLUMN IF EXISTS subject_en;

ALTER TABLE public.email_management_settings
    DROP COLUMN IF EXISTS slack_invite_expires_at,
    DROP COLUMN IF EXISTS slack_invite_url;

COMMIT;
