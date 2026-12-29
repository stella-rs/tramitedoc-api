-- Auditoría completa: además de las firmas (kind = 'signature'), cada cambio, prueba o intento rechazado (kind = 'event').
ALTER TABLE sign_audit
    ADD COLUMN IF NOT EXISTS kind        TEXT NOT NULL DEFAULT 'signature' CHECK (kind IN ('signature', 'event')),
    ADD COLUMN IF NOT EXISTS actor_kind  TEXT CHECK (actor_kind IN ('admin', 'system', 'signer')),
    -- Sin clave foránea: el historial se conserva aunque se borre la entidad.
    ADD COLUMN IF NOT EXISTS tenant_id   UUID,
    ADD COLUMN IF NOT EXISTS target_type TEXT,
    ADD COLUMN IF NOT EXISTS target_id   TEXT,
    ADD COLUMN IF NOT EXISTS target_name TEXT,
    ADD COLUMN IF NOT EXISTS detail      TEXT,
    ADD COLUMN IF NOT EXISTS fields      TEXT;

-- Las firmas anteriores toman la entidad actual de su credencial.
UPDATE sign_audit s SET tenant_id = k.tenant_id
FROM api_keys k
WHERE k.id = s.api_key_id AND s.tenant_id IS NULL AND k.tenant_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sign_audit_kind   ON sign_audit (kind, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_sign_audit_tenant ON sign_audit (tenant_id, ts DESC);
