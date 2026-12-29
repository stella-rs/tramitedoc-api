-- 2.x: clave que protege cada certificado del servidor. Solo su hash Argon2id; NULL = sin clave (los anteriores).
ALTER TABLE server_certificates
    ADD COLUMN IF NOT EXISTS key_hash         TEXT,
    ADD COLUMN IF NOT EXISTS key_failures     INTEGER     NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS key_locked_until TIMESTAMPTZ;
