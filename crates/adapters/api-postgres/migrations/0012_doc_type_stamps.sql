-- 2.x: posición fija de cada sello por tipo de documento del SGD de una entidad.
-- Se aplica al firmar (`/api/sign`, `/api/sign-sessions`) cuando la petición trae `doc_type_code`.
-- Sin FK al catálogo: si el SGD retira un tipo, su configuración se conserva (como las plantillas).
CREATE TABLE IF NOT EXISTS doc_type_stamps (
    tenant_id      UUID             NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    doc_type_code  TEXT             NOT NULL,
    stamp_style    TEXT             NOT NULL
                                    CHECK (stamp_style IN ('firma', 'visto_bueno', 'solo_logo', 'recibido')),
    page_mode      TEXT             NOT NULL CHECK (page_mode IN ('first', 'last', 'all', 'list')),
    pages          BIGINT[]         NOT NULL DEFAULT '{}',
    stamp_x        DOUBLE PRECISION NOT NULL CHECK (stamp_x >= 0 AND stamp_x <= 1),
    stamp_y        DOUBLE PRECISION NOT NULL CHECK (stamp_y >= 0 AND stamp_y <= 1),
    -- Bloqueado: la petición no puede cambiar la posición ni las páginas.
    locked         BOOLEAN          NOT NULL DEFAULT FALSE,
    -- Sube en cada cambio; quien edita envía la que leyó para no pisar cambios ajenos.
    version        INT              NOT NULL DEFAULT 1,
    updated_by     TEXT             NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, doc_type_code, stamp_style)
);
