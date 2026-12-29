# Contrato REST del modo servidor

`session.json` congela lo que responde la API REST de la versión 1.x
(`tramitedoc-agent api`, FastAPI) en una sesión de 64 pasos: autenticación,
keys, dominios permitidos, firmas, errores, auditoría, expiración y revocación.
Cada paso depende de los anteriores, por eso es un solo archivo en orden.

## Origen

Se capturó una sola vez ejecutando la app FastAPI **real** de la 1.x
(`tramitedoc-agent-py`) contra un PostgreSQL **real**, con un servidor HTTP
local para los PDFs y el PFX de prueba. Solo se simuló:

- el JWT de Zitadel: `admin-token` (rol admin), `user-token` (sin rol),
  `expired-token` y cualquier otro (inválido). La verificación de firma del JWT
  se prueba aparte, en `crates/adapters/api-zitadel/tests/zitadel.rs`;
- la identidad del equipo (usuario, IP, hostname), que va en la "Ubicación" PAdES;
- los logos instalados (no hay), para que el resultado no dependa del equipo.

La sesión está congelada. El script de captura quedó en el historial
(en el historial de tramitedoc-agent: `git show 85e529a:scripts/fase5/capture_rest.py`).

## Formato

Cada paso tiene `request` (`method`, `path`, `auth`, `body`) y `response`
(`status`, cabeceras relevantes y cuerpo normalizado).

- `auth`: `jwt:<token>`, `key:<etiqueta>` (key creada en un paso anterior) o
  `raw:<valor de Authorization>`.
- `bind`: después de listar keys, asocia una etiqueta al id de la key con ese
  nombre; `{etiqueta}` en `path` se reemplaza por ese id.
- `save_as`: guarda el PDF firmado en `/signed/` del servidor local (lo usan
  `/api/signatures` y `/api/validate`).
- Normalización: `<HTTP>` (servidor local), `<API_KEY>`, `<ID:etiqueta>`,
  `<UUID>`, `<TS>` (fechas ISO, salvo la vigencia fija de la PKI de prueba),
  `<SHA256>` (`pdf_hash`) y `<PDF_DATE>`. De los PDFs solo se compara que
  existan (`pdf_bytes` depende del motor PAdES).

La prueba es `services/tramitedoc-api/tests/contract_rest.rs`.

## Diferencias intencionales

| Paso | Diferencia |
| --- | --- |
| `health` | `version` es la del binario Rust. |
| `sign-bad-password`, `certificate-details-bad-password` | El detalle del error lo da la biblioteca PKCS#12; se compara el prefijo `No se pudo cargar el PFX (contraseña incorrecta?): `. |
| `sign-source-404`, `audit` | La 1.x repetía la frase del servidor (`HTTP Error 404: File not found`); la 2.x usa la estándar (`Not Found`). Se compara `HTTP Error 404`. |
| `create-key-with-options`, `list-keys-options`, `get-key-options` | **Corrección**: la 2.x respeta `check_domains` y `expires_at` al crear la key; la 1.x los ignoraba. |

Campos que la 2.x **agrega** sin cambiar los de la 1.x (la prueba no los compara):

- Auditoría: `signer` (usuario de Zitadel: `sub`, `name`, `email`, `dni`, `mfa`), `cert_subject`,
  `cert_serial`, `client_ip` y `session_id`, solo cuando existen. Los `id` de sus filas ya no son
  consecutivos (los eventos de la 2.x también usan números), así que no se comparan.
- Keys: `require_signer`, solo cuando está activo.
- Endpoints nuevos `/api/sign-sessions*` (firma con DNIe) y la cabecera opcional `X-Signer-Token`.
- Campo opcional `stamp_style` en `/api/sign` y endpoints nuevos `/api/admin/keys/{id}/logos*`
  (logos por sistema); la sesión no los usa, así que no cambian ningún paso.

Otras diferencias que la sesión no cubre:

- **Sin `ZITADEL_PROJECT_ID`**, la 1.x no verificaba el rol y cualquier usuario
  de la organización era administrador. la 2.x responde 500 hasta que se configure.
- Los JWT con errores que no son de vencimiento ni de formato devuelven el
  texto de PyJWT equivalente (`Signature verification failed`, `Invalid issuer`,
  `Audience doesn't match`…); los casos raros pueden diferir.
- Los 422 de tipos inválidos (no de campos faltantes) tienen la forma de
  pydantic, pero `type` y `msg` no son idénticos.
- No hay `/docs` ni `/openapi.json`: para explorar la API está gRPC reflection.
- `logo_path` se ignora (el servidor no lee su disco a pedido del cliente).
- `LOGO_URL` y `TSA_URL` del entorno sí se aplican (la 1.x no los usaba en REST).
- Los dominios permitidos se guardan en minúsculas.
- "Ubicación" de la firma: `Firma <versión>`; la sesión conserva el `Firma GRA <versión>` que capturó la 1.x.
- `limit`/`offset` negativos en la auditoría son 422 (en la 1.x, error de PostgreSQL).
- **Agregados de la 2.x** que la sesión no usa: perfiles de firma (`/api/admin/profiles*` y el
  campo opcional `profile_id` en `/api/sign*`) y CORS (`server.cors_origins`, vacío por defecto).
  Sin `profile_id` la firma es idéntica; `motivo`/`page_mode` en `null` cuentan como ausentes.
