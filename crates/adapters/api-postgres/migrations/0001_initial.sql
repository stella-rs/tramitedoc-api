-- Tramitedoc API — schema inicial

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- -------------------------------------------------------------------
-- API Keys
-- -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS api_keys (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT        NOT NULL,
    key_hash        TEXT        NOT NULL UNIQUE,   -- SHA-256 hex del raw key
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    check_domains   BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ                    -- NULL = sin expiración
);

CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys (key_hash);

-- -------------------------------------------------------------------
-- Dominios permitidos por key (api_key_id = NULL → global)
-- -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS allowed_domains (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    api_key_id  UUID        REFERENCES api_keys (id) ON DELETE CASCADE,
    domain      TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (api_key_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_allowed_domains_key ON allowed_domains (api_key_id);

-- -------------------------------------------------------------------
-- Auditoría de firmas
-- -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sign_audit (
    id             BIGSERIAL   PRIMARY KEY,
    api_key_id     UUID        REFERENCES api_keys (id),
    action         TEXT        NOT NULL,            -- 'sign_document' | 'sign_membrete_document'
    pfx_domain     TEXT,                            -- dominio del PFX (no la URL completa)
    pdf_hash       TEXT,                            -- SHA-256 del PDF firmado
    pages_stamped  INT,
    success        BOOLEAN     NOT NULL,
    error          TEXT,
    ts             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sign_audit_key  ON sign_audit (api_key_id);
CREATE INDEX IF NOT EXISTS idx_sign_audit_ts   ON sign_audit (ts DESC);
