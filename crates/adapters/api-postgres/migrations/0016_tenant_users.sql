-- 2.x: usuarios activos del SGD de cada entidad (DNI y nombre), para saber de quién es cada certificado.
-- El SGD envía la lista completa: los que ya no vienen se borran.
CREATE TABLE IF NOT EXISTS tenant_users (
    tenant_id   UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    dni         TEXT        NOT NULL,
    full_name   TEXT        NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, dni)
);
