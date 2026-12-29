-- 2.x: la guía de prueba pasa del PDF de prueba al tipo de documento, y el PDF se genera desde la plantilla.
-- Sin FK al catálogo (como doc_type_stamps): si el SGD retira un tipo y vuelve, conserva su guía.
CREATE TABLE IF NOT EXISTS doc_type_guides (
    tenant_id      UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    doc_type_code  TEXT        NOT NULL,
    profile_id     UUID        NULL REFERENCES signing_profiles (id) ON DELETE SET NULL,
    stamp_style    TEXT        NULL CHECK (stamp_style IN ('firma', 'visto_bueno', 'solo_logo', 'recibido')),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, doc_type_code)
);

-- Las guías que tenían los PDF de prueba vinculados a un tipo (los PDF no se tocan).
INSERT INTO doc_type_guides (tenant_id, doc_type_code, profile_id, stamp_style)
SELECT tenant_id, doc_type_code, profile_id, stamp_style
  FROM tenant_samples
 WHERE doc_type_code IS NOT NULL AND (profile_id IS NOT NULL OR stamp_style IS NOT NULL)
ON CONFLICT (tenant_id, doc_type_code) DO NOTHING;

-- PDF generado desde cada plantilla; vale solo mientras docx_sha256 sea el de la plantilla.
CREATE TABLE IF NOT EXISTS tenant_template_pdfs (
    tenant_id      UUID        NOT NULL,
    doc_type_code  TEXT        NOT NULL,
    docx_sha256    TEXT        NOT NULL,
    pdf            BYTEA       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, doc_type_code),
    FOREIGN KEY (tenant_id, doc_type_code)
        REFERENCES tenant_templates (tenant_id, doc_type_code) ON DELETE CASCADE
);
