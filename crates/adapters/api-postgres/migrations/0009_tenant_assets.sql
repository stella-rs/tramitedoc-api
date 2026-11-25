-- 2.x: recursos por entidad. Logos que heredan sus sistemas (si el sistema no tiene uno propio del tipo),
-- certificados de prueba (solo para la consola, nunca para firmas reales) y plantillas de prueba (PDF).
CREATE TABLE IF NOT EXISTS tenant_logos (
    tenant_id   UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind        TEXT        NOT NULL
                            CHECK (kind IN ('firma', 'visto_bueno', 'solo_logo', 'recibido', 'membrete')),
    png         BYTEA       NOT NULL,
    sha256      TEXT        NOT NULL,
    width       INT         NOT NULL,
    height      INT         NOT NULL,
    size_bytes  INT         NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, kind)
);

ALTER TABLE server_certificates
    ADD COLUMN IF NOT EXISTS is_test BOOLEAN NOT NULL DEFAULT FALSE;

-- Cada plantilla se prueba con su guía: un perfil de firma (global o de un sistema de la entidad) o un estilo de sello.
CREATE TABLE IF NOT EXISTS tenant_samples (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name         TEXT        NOT NULL,
    description  TEXT        NOT NULL DEFAULT '',
    filename     TEXT        NOT NULL,
    pdf          BYTEA       NOT NULL,
    pages        INT         NOT NULL,
    size_bytes   INT         NOT NULL,
    sha256       TEXT        NOT NULL,
    profile_id   UUID        REFERENCES signing_profiles (id) ON DELETE SET NULL,
    stamp_style  TEXT        CHECK (stamp_style IN ('firma', 'visto_bueno', 'solo_logo', 'recibido')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);
