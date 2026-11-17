-- 2.x: entidades. Cada una tiene su propio Zitadel; sus sistemas (API keys) y certificados le pertenecen.
-- Las keys y certificados sin entidad (NULL) siguen validándose con el zitadel.issuer global.
CREATE TABLE IF NOT EXISTS tenants (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        TEXT        NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]{18}$'),
    name        TEXT        NOT NULL UNIQUE,
    issuer      TEXT        NOT NULL,
    audiences   TEXT[]      NOT NULL CHECK (cardinality(audiences) > 0),
    dni_claim   TEXT        NOT NULL DEFAULT 'dni',
    is_active   BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants (id) ON DELETE RESTRICT;
ALTER TABLE server_certificates
    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants (id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys (tenant_id);
CREATE INDEX IF NOT EXISTS idx_server_certificates_tenant ON server_certificates (tenant_id);
