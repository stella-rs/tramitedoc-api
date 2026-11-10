-- 2.x: sistemas que exigen usuario firmante (Zitadel) y auditoría de quién firmó, con qué certificado y desde dónde.
ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS require_signer BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE sign_audit
    ADD COLUMN IF NOT EXISTS signer_name   TEXT,
    ADD COLUMN IF NOT EXISTS signer_email  TEXT,
    ADD COLUMN IF NOT EXISTS signer_dni    TEXT,
    ADD COLUMN IF NOT EXISTS signer_mfa    BOOLEAN,
    ADD COLUMN IF NOT EXISTS cert_subject  TEXT,
    ADD COLUMN IF NOT EXISTS cert_serial   TEXT,
    ADD COLUMN IF NOT EXISTS client_ip     TEXT,
    ADD COLUMN IF NOT EXISTS session_id    UUID;

CREATE INDEX IF NOT EXISTS idx_sign_audit_dni ON sign_audit (signer_dni);
