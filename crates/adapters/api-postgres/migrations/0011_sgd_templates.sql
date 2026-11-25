-- 2.x: tramitedoc es la fuente de verdad de las plantillas DOCX del SGD de cada entidad.
-- El SGD empuja su catálogo de tipos de documento (con el SHA-256 de la plantilla que tiene, si tiene).
CREATE TABLE IF NOT EXISTS sgd_document_types (
    tenant_id            UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    code                 TEXT        NOT NULL,
    name                 TEXT        NOT NULL,
    group_code           TEXT        NOT NULL DEFAULT '',
    active               BOOLEAN     NOT NULL DEFAULT TRUE,
    sgd_template_sha256  TEXT        NULL,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, code)
);

-- Sin FK al catálogo: si el SGD retira un tipo, la plantilla se conserva (huérfana).
CREATE TABLE IF NOT EXISTS tenant_templates (
    tenant_id      UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    doc_type_code  TEXT        NOT NULL,
    filename       TEXT        NOT NULL,
    docx           BYTEA       NOT NULL,
    sha256         TEXT        NOT NULL,
    size_bytes     INT         NOT NULL,
    source         TEXT        NOT NULL CHECK (source IN ('console', 'sgd')),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, doc_type_code)
);

-- El PDF de prueba de cada tipo (a lo sumo uno por tipo y entidad).
ALTER TABLE tenant_samples
    ADD COLUMN IF NOT EXISTS doc_type_code TEXT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS tenant_samples_doc_type_uniq
    ON tenant_samples (tenant_id, doc_type_code) WHERE doc_type_code IS NOT NULL;
