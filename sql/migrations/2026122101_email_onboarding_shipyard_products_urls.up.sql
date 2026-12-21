BEGIN;

UPDATE public.email_onboarding_steps
SET
    body = REPLACE(
        body,
        'raw.githubusercontent.com/ai-workspace-xstream/Xray-examples/',
        'raw.githubusercontent.com/shipyard-products/Xray-examples/'
    ),
    body_en = REPLACE(
        body_en,
        'raw.githubusercontent.com/ai-workspace-xstream/Xray-examples/',
        'raw.githubusercontent.com/shipyard-products/Xray-examples/'
    ),
    version = version + 1,
    updated_at = NOW()
WHERE body LIKE '%raw.githubusercontent.com/ai-workspace-xstream/Xray-examples/%'
   OR body_en LIKE '%raw.githubusercontent.com/ai-workspace-xstream/Xray-examples/%';

COMMIT;
