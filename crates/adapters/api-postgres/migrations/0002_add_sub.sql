-- Agrega columna sub (Zitadel subject) a sign_audit y hace api_key_id opcional
ALTER TABLE sign_audit
    ADD COLUMN IF NOT EXISTS sub TEXT,
    ALTER COLUMN api_key_id DROP NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sign_audit_sub ON sign_audit (sub);
