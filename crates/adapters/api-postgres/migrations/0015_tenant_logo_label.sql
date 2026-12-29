-- "| Firma Digital" next to the entity's logo in its `firma` stamps (drawn by the signing engine).
ALTER TABLE tenants ADD COLUMN logo_label BOOLEAN NOT NULL DEFAULT FALSE;
