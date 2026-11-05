# Tramitedoc Signing API — REST

Servidor de firma `tramitedoc-api` (versión `2.x`): firma de PDFs con certificados `.pfx`, sin
instalar nada en el equipo del usuario final. Misma API REST y misma base de datos que las
versiones 1.x (las keys existentes siguen valiendo), y además **gRPC** (`tramitedoc.v1`, protos
en `tramitedoc-agent/proto/tramitedoc/v1`) en el mismo puerto. Diferencias con la 1.x:
`contracts/rest/README.md`.

Base URL de producción: `https://api.firma.regionayacucho.gob.pe`

---

## Levantar el servidor

Desarrollo (base + servidor):

```bash
cp .env.example .env
GITHUB_TOKEN=$(gh auth token) docker compose up -d --build   # el token lee el motor de tramitedoc-agent
```

| Servicio         | Puerto | Descripción                     |
| ---------------- | ------ | ------------------------------- |
| `tramitedoc-api` | 8000   | REST + gRPC (HTTP/1.1 y HTTP/2) |
| `tramitedoc-db`  | 5434   | PostgreSQL                      |

Sin Docker: `make run` (levanta PostgreSQL y el servidor; lee `.env` y `config/`).

Producción: la imagen `ghcr.io/<owner>/tramitedoc-api:<versión>` (`docker/Dockerfile`). Al
iniciar aplica el esquema pendiente (`TRAMITEDOC_AUTO_MIGRATE=false` para desactivarlo). gRPC
necesita HTTP/2: detrás de un proxy, este tiene que hablar HTTP/2 (h2c) con el backend.

```bash
docker run --env-file .env -p 8000:8000 ghcr.io/<owner>/tramitedoc-api:2.0.0
```

### Configuración

Por capas, como viper; cada capa pisa a la anterior:

1. Valores por defecto del binario.
2. `config/default.toml` (documenta todas las claves), `config/{TRAMITEDOC_ENV}.toml` y
   `config/local.toml` (ignorado por git). La carpeta se cambia con `TRAMITEDOC_CONFIG_DIR`; en la
   imagen es `/etc/tramitedoc`.
3. Las variables de la 1.x (tabla de abajo), para que los despliegues actuales sigan igual.
4. `TRAMITEDOC__SECCION__CLAVE`, por ejemplo `TRAMITEDOC__SERVER__PORT=9000` o
   `TRAMITEDOC__LOG__FORMAT=pretty`.

Los secretos (`DATABASE_URL`, credenciales) van en variables de entorno, no en los TOML.

Logs: `log.format = "json"` (por defecto) escribe un objeto JSON por línea, al estilo zerolog, con
`timestamp`, `level`, `message`, `target`, los campos del evento y el span de la petición
(`request_id`, `method`, `path`); al terminar cada petición se registra `status` y `latency_ms`.
`pretty` es para desarrollo. Cada respuesta lleva `x-request-id` (el del cliente o uno generado).

### Variables de entorno (1.x)

| Variable                                      | Default                       | Descripción                                                              |
| --------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------ |
| `DATABASE_URL`                                | —                             | **Obligatoria.** PostgreSQL.                                             |
| `ZITADEL_ISSUER`                              | —                             | Emisor OIDC de los JWT de administración.                                |
| `ZITADEL_PROJECT_ID`                          | —                             | **Obligatoria para administrar**: sin ella, `/api/admin/*` responde 500. |
| `ZITADEL_CLIENT_ID`                           | —                             | Si se define, se exige como `aud` del JWT.                               |
| `TRAMITEDOC_API_HOST` / `TRAMITEDOC_API_PORT` | `0.0.0.0` / `8000`            | Dirección de escucha.                                                    |
| `TRAMITEDOC_LOG_LEVEL` o `LOG_LEVEL`          | `info`                        | Nivel de log.                                                            |
| `TSL_URL`                                     | TSL de INDECOPI               | Raíces de confianza para validar.                                        |
| `LOGO_URL`                                    | —                             | Logo por defecto si la petición no trae `logo_url`.                      |
| `TSA_URL`                                     | —                             | TSA RFC 3161: firmas PAdES-B-T (B-LT con `LTV`).                         |
| `LTV`                                         | `true`                        | Con TSA, incrustar cadenas y revocación.                                 |
| `VALIDATION_ONLINE`                           | `true`                        | Al validar, consultar AIA, OCSP y CRL.                                   |
| `TRUST_ANCHORS`                               | —                             | Raíces adicionales (rutas PEM/DER separadas por comas).                  |
| `TRAMITEDOC_ASSETS_PATH`                      | `~/.config/tramitedoc/assets` | `logo.png` y `logo-vb.png` por defecto.                                  |
| `TRAMITEDOC_AUTO_MIGRATE`                     | `true`                        | Aplicar el esquema al iniciar.                                           |

---

## Autenticación

La API usa dos esquemas de autenticación según el tipo de endpoint:

| Tipo de endpoint       | Esquema     | Header                            |
| ---------------------- | ----------- | --------------------------------- |
| Firma (`/api/sign*`)   | API Key     | `Authorization: Bearer tda_<key>` |
| Admin (`/api/admin/*`) | JWT Zitadel | `Authorization: Bearer <jwt>`     |

### Gestión de API Keys

Las keys se crean desde la CLI o desde los endpoints de admin.

```bash
# Crear key (opcional: --check-domains y --expires-at 2027-01-01T00:00:00Z)
DATABASE_URL=postgresql://... tramitedoc-api create-key --name "SGD Backend"

# Listar keys
DATABASE_URL=postgresql://... tramitedoc-api list-keys
```

`tramitedoc-api migrate` aplica el esquema sin levantar el servidor.

Las keys tienen el prefijo `tda_` y se muestran **una sola vez** al crearlas.

---

## Endpoints de firma

### `GET /api/health`

Verifica que el servicio esté activo. No requiere autenticación.

```bash
curl https://api.firma.regionayacucho.gob.pe/api/health
```

```json
{
  "status": "ok",
  "version": "1.0.1",
  "service": "tramitedoc-api"
}
```

---

### `POST /api/sign`

Firma un PDF con sello de firma digital. Devuelve el PDF firmado como binario.

```bash
curl -X POST https://api.firma.regionayacucho.gob.pe/api/sign \
  -H "Authorization: Bearer tda_<KEY>" \
  -H "Content-Type: application/json" \
  -o documento_firmado.pdf \
  -d '{
    "url": "https://mi-servidor.com/documento.pdf",
    "filename": "documento.pdf",
    "pfx_url": "https://mi-servidor.com/firma.pfx",
    "pfx_password": "clave_exportacion",
    "cargo": "Gerente General",
    "motivo": "Aprobación",
    "lugar": "Ayacucho Peru",
    "logo_url": "https://mi-servidor.com/logo.png",
    "page_mode": "first"
  }'
```

**Body:**

| Campo            | Tipo    | Req | Default            | Descripción                                                          |
| ---------------- | ------- | --- | ------------------ | -------------------------------------------------------------------- |
| `url`            | string  | ✓   | —                  | URL del PDF a firmar.                                                |
| `filename`       | string  | ✓   | —                  | Nombre del archivo (define el nombre del output).                    |
| `pfx_url`        | string  | ✓\* | `""`               | URL del archivo `.pfx`.                                              |
| `pfx_password`   | string  |     | `""`               | Contraseña de exportación del `.pfx`.                                |
| `certificate_id` | string  | ✓\* | `""`               | ID del certificado (modo DNIe/Windows, no disponible en servidor).   |
| `pin`            | string  |     | `""`               | PIN del certificado.                                                 |
| `cargo`          | string  |     | `""`               | Cargo del firmante (aparece en el sello).                            |
| `ruc`            | string  |     | `""`               | RUC de la institución.                                               |
| `motivo`         | string  |     | `"Firma Digital"`  | Motivo de firma.                                                     |
| `lugar`          | string  |     | `"Ayacucho, Peru"` | Lugar de la firma.                                                   |
| `logo_url`       | string  |     | `""`               | URL del logo PNG para el sello.                                      |
| `visto_bueno`    | boolean |     | `false`            | `true` = sello de Visto Bueno (izquierda, apilable).                 |
| `page_mode`      | string  |     | `"all"`            | `"first"`, `"last"`, `"all"`, `"list"`.                              |
| `pages`          | int[]   |     | `[]`               | Páginas específicas (base 1) cuando `page_mode` es `"list"`.         |
| `stamp_x`        | float   |     | `0.0`              | Posición X del sello (0–1, relativo al ancho). `0.0` usa el default. |
| `stamp_y`        | float   |     | `0.0`              | Posición Y del sello (0–1, relativo al alto). `0.0` usa el default.  |

\* Se requiere `pfx_url` **o** `certificate_id`.

**Respuesta exitosa — `200 OK`:**

```
Content-Type: application/pdf
Content-Disposition: attachment; filename="documento[F].pdf"
Content-Length: 294987
X-Filename: documento[F].pdf
X-Pages-Stamped: 1

<bytes del PDF firmado>
```

El nombre del archivo firmado tiene el sufijo `[F]` (ej. `documento[F].pdf`).

**Ejemplo en JavaScript/TypeScript:**

```typescript
const response = await fetch("https://api.firma.regionayacucho.gob.pe/api/sign", {
  method: "POST",
  headers: {
    Authorization: `Bearer ${apiKey}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    url: "https://mi-servidor.com/documento.pdf",
    filename: "documento.pdf",
    pfx_url: "https://mi-servidor.com/firma.pfx",
    pfx_password: "clave",
    cargo: "Gerente General",
    motivo: "Aprobación",
    lugar: "Ayacucho Peru",
    logo_url: "https://mi-servidor.com/logo.png",
    page_mode: "first",
  }),
});

const filename = response.headers.get("X-Filename"); // "documento[F].pdf"
const pagesStamped = response.headers.get("X-Pages-Stamped"); // "1"
const pdfBlob = await response.blob();
```

---

### `POST /api/sign-membrete`

Firma la primera página con sello de membrete institucional: nombre del documento y lugar/fecha a la izquierda, bloque de firma (logo + nombre, cargo, fecha) a la derecha.

```bash
curl -X POST https://api.firma.regionayacucho.gob.pe/api/sign-membrete \
  -H "Authorization: Bearer tda_<KEY>" \
  -H "Content-Type: application/json" \
  -o oficio_firmado.pdf \
  -d '{
    "url": "https://mi-servidor.com/oficio.pdf",
    "filename": "oficio.pdf",
    "pfx_url": "https://mi-servidor.com/firma.pfx",
    "pfx_password": "clave_exportacion",
    "cargo": "Gerente General",
    "motivo": "Aprobación",
    "logo_url": "https://mi-servidor.com/logo.png",
    "lugar_y_fecha": "Ayacucho, 29 de Mayo del 2026",
    "nombre_doc": "OFICIO N° 000123-2026-GRA/GG"
  }'
```

**Body — campos adicionales respecto a `/api/sign`:**

| Campo           | Tipo   | Req | Descripción                                                                   |
| --------------- | ------ | --- | ----------------------------------------------------------------------------- |
| `lugar_y_fecha` | string | ✓   | Texto de lugar y fecha del documento (ej. `"Ayacucho, 29 de Mayo del 2026"`). |
| `nombre_doc`    | string | ✓   | Título o número del documento (ej. `"OFICIO N° 000123-2026-GRA/GG"`).         |

Los campos `visto_bueno`, `page_mode`, `pages`, `stamp_x`, `stamp_y` no aplican para este endpoint (siempre firma solo la primera página).

**Respuesta exitosa — `200 OK`:**

```
Content-Type: application/pdf
Content-Disposition: attachment; filename="oficio[F].pdf"
Content-Length: 312450
X-Filename: oficio[F].pdf
X-Pages-Stamped: 1

<bytes del PDF firmado>
```

---

### `POST /api/certificate-details`

Descarga un `.pfx` desde una URL y devuelve los datos del certificado que contiene (titular, emisor, vigencia), sin firmar ningún documento. No requiere `certificate_id`: el certificado se identifica por `pfx_url`, no por un ID guardado — el servicio no persiste certificados, solo los descarga y lee al vuelo en cada llamada.

```bash
curl -X POST https://api.firma.regionayacucho.gob.pe/api/certificate-details \
  -H "Authorization: Bearer tda_<KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "pfx_url": "https://mi-servidor.com/firma.pfx",
    "pfx_password": "clave_exportacion"
  }'
```

**Body:**

| Campo          | Tipo   | Req | Default | Descripción                                   |
| -------------- | ------ | --- | ------- | --------------------------------------------- |
| `pfx_url`      | string | ✓   | —       | URL del archivo `.pfx`/`.p12` a inspeccionar. |
| `pfx_password` | string |     | `""`    | Contraseña de exportación del `.pfx`.         |

Si la API key tiene `check_domains` activo, el dominio de `pfx_url` debe estar en su lista de dominios permitidos (igual que en `/api/sign`).

**Respuesta exitosa — `200 OK`:**

```json
{
  "details": {
    "subject": "CN=JUAN PEREZ GOMEZ,...",
    "issuer": "CN=AUTORIDAD CERTIFICADORA,...",
    "serial_number": "123456789012345",
    "not_before": "2024-01-15T00:00:00+00:00",
    "not_after": "2026-01-15T23:59:59+00:00",
    "is_ca": false,
    "is_valid": true,
    "status": "vigente",
    "checked_at": "2026-08-04T10:30:00-05:00"
  }
}
```

`is_valid`/`status` solo evalúan vigencia por fecha (`not_before`/`not_after`) contra la hora actual del servidor en zona horaria `America/Lima` — **no** valida cadena de confianza, revocación (CRL/OCSP) ni que el certificado esté en la Lista de Confianza INDECOPI. `status` puede ser `no_iniciado`, `vigente` o `vencido`.

---

## Endpoints de administración

Requieren JWT de Zitadel con rol `admin` en el proyecto configurado.

```
Authorization: Bearer <jwt_zitadel>
```

---

### `POST /api/admin/keys`

Crea una nueva API key. La key se muestra **una sola vez**.

```bash
curl -X POST https://api.firma.regionayacucho.gob.pe/api/admin/keys \
  -H "Authorization: Bearer <JWT>" \
  -H "Content-Type: application/json" \
  -d '{"name": "SGD Backend GORE Ayacucho", "check_domains": false}'
```

**Body:**

| Campo           | Tipo    | Req | Default | Descripción                                                                             |
| --------------- | ------- | --- | ------- | --------------------------------------------------------------------------------------- |
| `name`          | string  | ✓   | —       | Nombre descriptivo de la key.                                                           |
| `check_domains` | boolean |     | `false` | Si `true`, valida que el dominio del `pfx_url` esté en la lista de dominios permitidos. |
| `expires_at`    | string  |     | `null`  | Fecha de expiración ISO 8601 (ej. `"2027-01-01T00:00:00Z"`). `null` = sin expiración.   |

**Respuesta — `201 Created`:**

```json
{
  "message": "API key creada. Guárdala, no se mostrará de nuevo.",
  "key": "tda_13887fc159f5e5c6...",
  "name": "SGD Backend GORE Ayacucho"
}
```

---

### `GET /api/admin/keys`

Lista todas las API keys registradas.

**Respuesta:**

```json
{
  "keys": [
    {
      "id": "uuid",
      "name": "SGD Backend GORE Ayacucho",
      "is_active": true,
      "check_domains": false,
      "created_at": "2026-06-01T14:40:02+00:00",
      "last_used_at": "2026-06-01T14:40:48+00:00",
      "expires_at": null
    }
  ],
  "total": 1
}
```

---

### `GET /api/admin/keys/{key_id}`

Detalle de una key incluyendo sus dominios permitidos.

**Respuesta:**

```json
{
  "id": "uuid",
  "name": "SGD Backend GORE Ayacucho",
  "is_active": true,
  "check_domains": true,
  "created_at": "2026-06-01T14:40:02+00:00",
  "last_used_at": "2026-06-01T14:40:48+00:00",
  "expires_at": null,
  "domains": [
    {
      "domain": "files.ejemplo.gob.pe",
      "created_at": "2026-06-01T15:00:00+00:00"
    }
  ]
}
```

---

### `PATCH /api/admin/keys/{key_id}`

Actualiza una key activa. Solo se actualizan los campos presentes en el body.

**Body:**

| Campo           | Tipo    | Descripción                                                           |
| --------------- | ------- | --------------------------------------------------------------------- |
| `name`          | string  | Nuevo nombre.                                                         |
| `check_domains` | boolean | Habilitar o deshabilitar validación de dominios.                      |
| `expires_at`    | string  | Nueva fecha de expiración ISO 8601. `null` para quitar la expiración. |

**Respuesta — `200 OK`:** La key actualizada (mismo formato que `GET /api/admin/keys/{key_id}` sin `domains`).

> No se puede modificar una key revocada (devuelve `409`).

---

### `DELETE /api/admin/keys/{key_id}`

Revoca una key (la desactiva permanentemente).

**Respuesta — `204 No Content`.**

---

### `POST /api/admin/keys/{key_id}/domains`

Agrega un dominio permitido a una key con `check_domains=true`.

```json
{ "domain": "files.ejemplo.gob.pe" }
```

> Requiere que la key esté activa y tenga `check_domains=true`. Devuelve `409` si no se cumple alguna condición o el dominio ya existe.

**Respuesta — `201 Created`:**

```json
{ "key_id": "uuid", "domain": "files.ejemplo.gob.pe" }
```

---

### `DELETE /api/admin/keys/{key_id}/domains/{domain}`

Elimina un dominio de la lista de una key.

**Respuesta — `204 No Content`.**

---

### `GET /api/admin/audit`

Consulta el log de firmas.

```
GET /api/admin/audit?limit=50&offset=0
```

**Respuesta:**

```json
{
  "audit": [
    {
      "id": "1",
      "api_key_id": "uuid",
      "key_name": "SGD Backend GORE Ayacucho",
      "action": "sign_document",
      "pfx_domain": "files.ejemplo.gob.pe",
      "pdf_hash": "sha256hex...",
      "pages_stamped": 1,
      "success": true,
      "error": null,
      "ts": "2026-06-01T14:40:48+00:00"
    }
  ],
  "limit": 50,
  "offset": 0
}
```

---

## Códigos de error

| HTTP | `detail`                                                                     | Causa                                                                        |
| ---- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| 401  | `API key inválida o inactiva`                                                | Token ausente, incorrecto, revocado o expirado.                              |
| 403  | `Dominio '<dominio>' no permitido para esta API key`                         | Key con `check_domains=true` y el dominio del `pfx_url` no está en la lista. |
| 403  | `La key requiere validación de dominio pero pfx_url no tiene dominio válido` | `check_domains=true` pero el `pfx_url` no tiene un dominio parseable.        |
| 404  | `Key no encontrada`                                                          | El `key_id` no existe.                                                       |
| 409  | `No se puede modificar una key revocada`                                     | Intentar actualizar/agregar dominio a una key inactiva.                      |
| 422  | detalle de validación                                                        | Body inválido (campos faltantes o mal formateados).                          |
| 500  | mensaje del error                                                            | Error en la firma (PFX inválido, PDF corrupto, timeout, etc.).               |

---

## Auditoría

Cada firma queda registrada automáticamente en la tabla `sign_audit`:

| Campo           | Descripción                                   |
| --------------- | --------------------------------------------- |
| `action`        | `sign_document` o `sign_membrete_document`    |
| `pfx_domain`    | Dominio del servidor PFX (no la URL completa) |
| `pdf_hash`      | SHA-256 del PDF firmado resultante            |
| `pages_stamped` | Número de páginas firmadas                    |
| `success`       | `true` si la firma fue exitosa                |
| `error`         | Mensaje de error si falló                     |
| `ts`            | Timestamp de la operación                     |

---

## Diferencia con el agente WebSocket

| Característica    | Agente de escritorio (`tramitedoc-agent`) | Servidor (`tramitedoc-api`) |
| ----------------- | ----------------------------------------- | --------------------------- |
| Protocolo         | `ws://localhost:8765`                     | `https://api.firma...`      |
| Requiere instalar | Sí (en cada PC del usuario)               | No                          |
| Firma con DNIe    | Sí                                        | No (solo PFX)               |
| Firma con PFX     | Sí                                        | Sí                          |
| Logo por URL      | Sí                                        | Sí                          |
| Respuesta firmado | Base64 en JSON                            | PDF binario con headers     |
| Autenticación     | Solo loopback; lista de orígenes opcional | Bearer token (API key)      |
| gRPC              | Local (`127.0.0.1:8766`, token de sesión) | Mismo puerto que REST       |
| Auditoría en BD   | No                                        | Sí (PostgreSQL)             |
| Deploy en nube    | No                                        | Sí                          |
