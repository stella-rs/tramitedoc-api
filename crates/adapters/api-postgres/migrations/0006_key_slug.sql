-- Public key identifier for console URLs (/system/<slug>): 18 chars [a-z0-9], unique.
-- Existing keys get a random one (md5 hex is [0-9a-f], a subset of the alphabet).

ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS slug TEXT;

UPDATE api_keys
   SET slug = substr(md5(gen_random_uuid()::text || id::text), 1, 18)
 WHERE slug IS NULL;

ALTER TABLE api_keys ALTER COLUMN slug SET NOT NULL;
ALTER TABLE api_keys ADD CONSTRAINT api_keys_slug_format CHECK (slug ~ '^[a-z0-9]{18}$');
CREATE UNIQUE INDEX IF NOT EXISTS uq_api_keys_slug ON api_keys (slug);
