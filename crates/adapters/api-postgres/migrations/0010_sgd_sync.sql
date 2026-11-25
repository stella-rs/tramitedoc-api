-- 2.x: último estado que reporta el SGD de cada entidad (con su API key de sistema).
CREATE TABLE IF NOT EXISTS sgd_status (
    api_key_id   UUID        PRIMARY KEY REFERENCES api_keys (id) ON DELETE CASCADE,
    version      TEXT        NOT NULL DEFAULT '',
    app_url      TEXT        NOT NULL DEFAULT '',
    checks       JSONB       NOT NULL DEFAULT '{}',
    remote_ip    TEXT        NULL,
    reported_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
