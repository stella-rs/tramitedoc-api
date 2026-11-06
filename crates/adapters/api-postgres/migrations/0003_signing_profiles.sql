-- Perfiles de firma (modelo "agente automatizado" de Firma Perú): parámetros por sistema/API key.
-- api_key_id = NULL → perfil global (lo puede usar cualquier key).

CREATE TABLE IF NOT EXISTS signing_profiles (
    id               UUID             PRIMARY KEY DEFAULT gen_random_uuid(),
    api_key_id       UUID             REFERENCES api_keys (id) ON DELETE CASCADE,
    name             TEXT             NOT NULL,
    signature_level  TEXT             NOT NULL DEFAULT 'B'
                                      CHECK (signature_level IN ('B', 'T', 'LT')),
    tsa_url          TEXT             NOT NULL DEFAULT '',
    reason           TEXT             NOT NULL DEFAULT '',
    cargo            TEXT             NOT NULL DEFAULT '',
    lugar            TEXT             NOT NULL DEFAULT '',
    page_mode        TEXT             NOT NULL DEFAULT 'all'
                                      CHECK (page_mode IN ('first', 'last', 'all', 'list')),
    pages            BIGINT[]         NOT NULL DEFAULT '{}',
    stamp_x          DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (stamp_x BETWEEN 0 AND 1),
    stamp_y          DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (stamp_y BETWEEN 0 AND 1),
    visto_bueno      BOOLEAN          NOT NULL DEFAULT FALSE,
    logo_url         TEXT             NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ      NOT NULL DEFAULT NOW()
);

-- Nombre único por key y entre los globales (NULL no choca en un UNIQUE normal).
CREATE UNIQUE INDEX IF NOT EXISTS uq_signing_profiles_key_name
    ON signing_profiles (api_key_id, name) WHERE api_key_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_signing_profiles_global_name
    ON signing_profiles (name) WHERE api_key_id IS NULL;
