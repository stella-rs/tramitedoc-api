-- 2.x: logos propios de cada sistema (uno por tipo de sello), aplicados al firmar si no se envía logo_url.
CREATE TABLE IF NOT EXISTS system_logos (
    api_key_id  UUID        NOT NULL REFERENCES api_keys (id) ON DELETE CASCADE,
    kind        TEXT        NOT NULL
                            CHECK (kind IN ('firma', 'visto_bueno', 'solo_logo', 'recibido', 'membrete')),
    png         BYTEA       NOT NULL,
    sha256      TEXT        NOT NULL,
    width       INT         NOT NULL,
    height      INT         NOT NULL,
    size_bytes  INT         NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (api_key_id, kind)
);

-- Estilo del sello por perfil; visto_bueno se mantiene (= stamp_style 'visto_bueno') para clientes 1.x.
ALTER TABLE signing_profiles
    ADD COLUMN IF NOT EXISTS stamp_style TEXT NOT NULL DEFAULT 'firma'
        CHECK (stamp_style IN ('firma', 'visto_bueno', 'solo_logo', 'recibido'));

UPDATE signing_profiles SET stamp_style = 'visto_bueno' WHERE visto_bueno AND stamp_style = 'firma';
