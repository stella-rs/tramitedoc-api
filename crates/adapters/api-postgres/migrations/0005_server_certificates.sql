-- 2.x: certificados guardados en el servidor (.pfx + contraseña cifrados con CERT_MASTER_KEY).
CREATE TABLE IF NOT EXISTS server_certificates (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name              TEXT        NOT NULL,
    subject           TEXT        NOT NULL,
    issuer            TEXT        NOT NULL,
    serial            TEXT        NOT NULL,
    dni               TEXT        NOT NULL DEFAULT '',
    not_before        TIMESTAMPTZ NOT NULL,
    not_after         TIMESTAMPTZ NOT NULL,
    allowed_subjects  TEXT[]      NOT NULL DEFAULT '{}',
    sealed            BYTEA       NOT NULL,
    is_active         BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at      TIMESTAMPTZ,
    UNIQUE (issuer, serial)
);

CREATE INDEX IF NOT EXISTS idx_server_certificates_dni ON server_certificates (dni);
