# Tramitedoc Signing API — REST

Servidor de firma `tramitedoc-api` (versión `2.x`): firma de PDFs con certificados `.pfx`, sin
instalar nada en el equipo del usuario final. Misma API REST y misma base de datos que las
versiones 1.x (las keys existentes siguen valiendo), y además **gRPC** (`tramitedoc.v1`, protos
en `tramitedoc-agent/proto/tramitedoc/v1`) en el mismo puerto. Diferencias con la 1.x:
`contracts/rest/README.md`.

Base URL de producción: `https://api.firma.example.gob.pe`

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

Sin Docker: `make setup` una vez y luego `make dev` (PostgreSQL en Docker y el servidor; lee `.env` y `config/`).

Producción: la imagen `ghcr.io/<owner>/tramitedoc-api:<versión>` (`Dockerfile`). Al
iniciar aplica el esquema pendiente (`TRAMITEDOC_AUTO_MIGRATE=false` para desactivarlo). gRPC
necesita HTTP/2: detrás de un proxy, este tiene que hablar HTTP/2 (h2c) con el backend.

```bash
docker run --env-file .env -p 8000:8000 ghcr.io/<owner>/tramitedoc-api:2.0.0
```

### Configuración

Por capas, como viper; cada capa pisa a la anterior:

1. Valores por defecto del binario.
2. `config/default.toml` (documenta todas las claves), `config/{APP_ENV}.toml` y
   `config/local.toml` (ignorado por git). La carpeta se cambia con `APP_CONFIG_DIR`; en la
   imagen es `/etc/tramitedoc`.
3. Las variables de la 1.x (tabla de abajo), para que los despliegues actuales sigan igual.
4. `TRAMITEDOC__SECCION__CLAVE` (nombre de la 2.0.0-beta.1, se sigue aceptando).
5. `APP__SECCION__CLAVE`, por ejemplo `APP__SERVER__PORT=9000` o `APP__LOG__FORMAT=pretty`.
   `APP_ENV` y `APP_CONFIG_DIR` reemplazan a `TRAMITEDOC_ENV` y `TRAMITEDOC_CONFIG_DIR` (también aceptados).

Los secretos (`DATABASE_URL`, credenciales) van en variables de entorno, no en los TOML.

CORS (para la consola web de administración, `tramitedoc-gui`): `server.cors_origins` lista los
orígenes permitidos, p. ej. `APP__SERVER__CORS_ORIGINS=https://consola.ejemplo.gob.pe,http://localhost:5173`.
Vacía (por defecto) no agrega cabeceras CORS; `*` permite cualquier origen. Se permiten
`GET`/`POST`/`PUT`/`PATCH`/`DELETE`/`OPTIONS` con las cabeceras `Authorization` y `Content-Type`, y el
navegador puede leer `x-request-id`, `content-disposition`, `x-filename` y `x-pages-stamped`.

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
| Agente en una sesión DNIe (`…/document`, `…/complete`) | Ticket de un solo uso | `Authorization: Bearer tds_<ticket>` |

### Usuario firmante (`X-Signer-Token`, 2.x)

Los sistemas cuyos usuarios entran con **Zitadel** mandan, además de su API key, el token del
usuario (JWT de acceso o ID token) en `X-Signer-Token`. La API lo valida con las claves de Zitadel
y registra en la auditoría quién firmó (`sub`, nombre, correo, DNI y si entró con segundo factor).

- `aud` debe ser uno de `zitadel.signer_audiences` (client ids de las apps de los sistemas o ids
  de proyecto; vacío = `zitadel.project_id`).
- El DNI sale de los metadatos del usuario (`urn:zitadel:iam:user:metadata`, clave
  `zitadel.dni_claim`, por defecto `dni`; el sistema pide el scope `urn:zitadel:iam:user:metadata`)
  o de un claim con ese nombre.
- **Con entidades** ([Entidades](#entidades-2x)): si la key pertenece a una entidad, el token se
  valida **solo** con el Zitadel de esa entidad (su `issuer`, sus `audiences` y su `dni_claim`); el
  `zitadel.*` global queda para la consola de administración y las keys sin entidad.
- Una key creada con `require_signer: true` rechaza (401) toda firma sin `X-Signer-Token`.
- Los sistemas **sin Zitadel** (login propio) no mandan la cabecera: firman con el agente en la PC
  del usuario (certificados de la máquina o DNIe) como siempre, o con su key si no la exige.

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
curl https://api.firma.example.gob.pe/api/health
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
curl -X POST https://api.firma.example.gob.pe/api/sign \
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
| `stamp_style`    | string  |     | —                  | 2.x: `firma`, `visto_bueno`, `solo_logo` o `recibido`; manda sobre `visto_bueno`. Ausente = el del perfil (o `visto_bueno` decide). |
| `page_mode`      | string  |     | `"all"`            | `"first"`, `"last"`, `"all"`, `"list"`.                              |
| `pages`          | int[]   |     | `[]`               | Páginas específicas (base 1) cuando `page_mode` es `"list"`.         |
| `stamp_x`        | float   |     | `0.0`              | Posición X del sello (0–1, relativo al ancho). `0.0` usa el default. |
| `stamp_y`        | float   |     | `0.0`              | Posición Y del sello (0–1, relativo al alto). `0.0` usa el default.  |
| `profile_id`     | string  |     | —                  | UUID de un [perfil de firma](#perfiles-de-firma) global o de la key. |
| `doc_type_code`  | string  |     | —                  | 2.x: tipo de documento del SGD; aplica la [posición del sello del tipo](#posición-de-los-sellos-por-tipo-2x). |

\* Se requiere `pfx_url` **o** `certificate_id`.

Con `profile_id`, los campos que la petición deja vacíos (o en `0`/`false`) toman el valor del
perfil; lo que trae la petición siempre manda. Ver [Perfiles de firma](#perfiles-de-firma).

Logo del sello: `logo_url` de la petición > `logo_url` del perfil > [logo del sistema](#logos-del-sistema-2x)
para el tipo de sello efectivo > logo por defecto del servidor (`signing.logo_url` / assets).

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
const response = await fetch("https://api.firma.example.gob.pe/api/sign", {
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
curl -X POST https://api.firma.example.gob.pe/api/sign-membrete \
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

Los campos `visto_bueno`, `stamp_style`, `page_mode`, `pages`, `stamp_x`, `stamp_y` no aplican para este endpoint (siempre firma solo la primera página).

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

Descarga un `.pfx` desde una URL y devuelve los datos del certificado que contiene (titular, emisor, vigencia), sin firmar ningún documento. No requiere `certificate_id`: el certificado se identifica por `pfx_url`, no por un ID guardado. En este modo (`pfx_url`) el servicio no guarda el `.pfx`: lo descarga y lee al vuelo en cada llamada. Para certificados guardados en tramitedoc, ver [Certificados en el servidor](#certificados-en-el-servidor-2x).

```bash
curl -X POST https://api.firma.example.gob.pe/api/certificate-details \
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
curl -X POST https://api.firma.example.gob.pe/api/admin/keys \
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

## Perfiles de firma

Modelo "agente automatizado" de Firma Perú: **una credencial (API key) por sistema** y, por
separado, los **parámetros de firma** que el administrador guarda como perfiles. El sistema solo
envía `profile_id` en `POST /api/sign` o `POST /api/sign-membrete`; el perfil completa los campos
que la petición deja vacíos y fija el nivel de firma.

- `key_id = null` → perfil **global**, usable por cualquier key. Si no, solo lo usa esa key
  (otra key recibe `403 El perfil de firma no pertenece a esta API key`).
- El nombre es único por key (y entre los globales).
- Precedencia al firmar: petición > perfil > configuración del servidor (`signing.*`).
- En `sign-membrete` el perfil no aporta posición, páginas ni visto bueno (el membrete no los usa).
- gRPC (`SigningService.Sign`) todavía no acepta perfiles: los protos de `tramitedoc.v1` no tienen
  ese campo.

### Correspondencia con los parámetros de Firma Perú

| Firma Perú              | Perfil                 | Notas                                                                   |
| ----------------------- | ---------------------- | ----------------------------------------------------------------------- |
| `signatureLevel`        | `signature_level`      | `B`, `T` o `LT` (PAdES baseline).                                       |
| `webTsa`                | `tsa_url`              | Vacío = `signing.tsa_url` del servidor.                                 |
| `signatureReason`       | `reason`               | Motivo (`motivo` de la petición).                                       |
| `stampPage`             | `page_mode` + `pages`  | `first`, `last`, `all` o `list` con páginas base 1.                     |
| `positionx`/`positiony` | `stamp_x`/`stamp_y`    | Fracciones de la página (0–1), no puntos; `0,0` = posición por defecto. |
| `role`                  | `cargo`                | Cargo en el sello.                                                      |
| `imageToStamp`          | `logo_url`             | Logo PNG del sello (por URL).                                           |
| `signatureStyle`        | `stamp_style`          | `firma`, `visto_bueno`, `solo_logo` o `recibido`.                       |
| —                       | `lugar`, `visto_bueno` | Propios del sello de Tramitedoc.                                        |

Niveles: `B` firma sin sello de tiempo; `T` agrega sello de tiempo (PAdES-B-T); `LT` además
incrusta cadenas y revocación (PAdES-B-LT) **si** el servidor tiene `signing.ltv = true` y la
información de validación está completa (si no, se entrega B-T). `T` y `LT` requieren TSA: la del
perfil o la del servidor.

**No soportado** (el motor de firma no lo implementa): `LTA` (se rechaza con 422; el nivel de largo
plazo disponible es `LT`), `stampTextSize`, `stampWordWrap`,
`certificationSignature` y las firmas XAdES/CAdES (solo PAdES).

### Formato

```json
{
  "id": "uuid",
  "key_id": "uuid o null",
  "name": "Resoluciones",
  "signature_level": "T",
  "tsa_url": "",
  "reason": "Soy el autor del documento",
  "cargo": "Gerente General",
  "lugar": "Ayacucho, Perú",
  "page_mode": "last",
  "pages": [],
  "stamp_x": 0.0,
  "stamp_y": 0.0,
  "visto_bueno": false,
  "stamp_style": "firma",
  "logo_url": "",
  "created_at": "2026-11-06T14:40:02.123456+00:00",
  "updated_at": "2026-11-06T14:40:02.123456+00:00"
}
```

Todos los endpoints requieren el JWT de administrador (como `/api/admin/keys`).

### `GET /api/admin/profiles`

`?key_id=<uuid>` (perfiles de esa key), `?key_id=global` (solo globales) o sin filtro (todos).
Más recientes primero.

**Respuesta:** `{"profiles": [ … ], "total": 1}`.

### `POST /api/admin/profiles`

| Campo                        | Tipo    | Req | Default | Validación                                                    |
| ---------------------------- | ------- | --- | ------- | ------------------------------------------------------------- |
| `name`                       | string  | ✓   | —       | No vacío; único por key.                                      |
| `key_id`                     | string  |     | `null`  | UUID de una key activa (`404` si no existe); `null` = global. |
| `signature_level`            | string  |     | `"B"`   | `B`, `T` o `LT`.                                              |
| `tsa_url`                    | string  |     | `""`    | Con `T`/`LT` es obligatoria si el servidor no tiene TSA.      |
| `reason`                     | string  |     | `""`    | Vacío = `"Firma Digital"` al firmar.                          |
| `cargo`, `lugar`, `logo_url` | string  |     | `""`    |                                                               |
| `page_mode`                  | string  |     | `"all"` | `first`, `last`, `all`, `list`.                               |
| `pages`                      | int[]   |     | `[]`    | Con `list`, al menos una; todas `>= 1`.                       |
| `stamp_x`, `stamp_y`         | float   |     | `0.0`   | Entre 0 y 1.                                                  |
| `visto_bueno`                | boolean |     | `false` | Siempre igual a `stamp_style == "visto_bueno"`.               |
| `stamp_style`                | string  |     | —       | `firma`, `visto_bueno`, `solo_logo` o `recibido` (otro → 422). |

`stamp_style` manda: si llega, fija `visto_bueno`. Si solo llega `visto_bueno` (clientes 1.x), el
estilo se deriva (`true` → `visto_bueno`, `false` → `firma`). En `PATCH`, `visto_bueno` solo
cambia el estilo entre `firma` y `visto_bueno` (`false` sobre `solo_logo`/`recibido` no lo toca).
Los perfiles existentes migran con `stamp_style = visto_bueno` si tenían `visto_bueno = true`.

**Respuesta — `201 Created`:** el perfil.

### `GET /api/admin/profiles/{profile_id}`

El perfil, o `404 Perfil de firma no encontrado`.

### `PATCH /api/admin/profiles/{profile_id}`

Mismos campos que al crear, todos opcionales: solo cambian los presentes (`"key_id": null` lo
vuelve global). El resultado completo se valida otra vez. **Respuesta:** el perfil actualizado.

### `DELETE /api/admin/profiles/{profile_id}`

**Respuesta — `204 No Content`.** Al eliminar una key de la base, sus perfiles se eliminan con ella.

### Prueba de firma: `POST /api/admin/keys/{key_id}/test-sign`

Firma una plantilla con un certificado de prueba y valida el resultado (sin auditoría).

```json
{
  "template": "a4-1p",
  "sample_id": "<uuid>",
  "doc_type_code": "OFI",
  "profile_id": "<uuid opcional>",
  "stamp_style": "recibido",
  "certificate_id": "<uuid opcional>"
}
```

- **Plantilla**: exactamente uno de `template` (incluida, ver `GET /api/admin/test-templates`),
  `sample_id` ([plantilla de la entidad](#plantillas-de-prueba-de-la-entidad)) o `doc_type_code` (firma
  el [PDF generado](#pdf-de-la-plantilla-y-guía-del-tipo-admin) desde la plantilla DOCX de ese tipo;
  404 si no tiene, 503 sin conversor, 422 si el DOCX no se puede convertir); ninguno o varios → 422.
  Una `sample_id` de otra entidad (o con una key sin entidad) → 404 `Plantilla de prueba no encontrada`.
- **Guía**: `profile_id` (global o de la key; de otra key → 403); sin él, el perfil de la plantilla
  de la entidad o la guía del tipo. Sin perfil: `stamp_style` del body o, si falta, el de esa guía. Estilo
  desconocido → 422.
- **Certificado**: `certificate_id` debe ser un [certificado de prueba](#certificados-de-prueba)
  activo de la entidad de la key (otro, real o desactivado → 403; id mal formado → 422; inexistente
  → 404). Sin él: el certificado de prueba activo más reciente de la entidad; si no tiene, el
  certificado de prueba incluido (`test/pki/fir.p12`). Si tiene [clave](#clave-del-certificado), va en `certificate_key`.
- Aplica los [logos](#logos-del-sistema-2x) igual que `/api/sign` (sistema > entidad > servidor).

Respuesta `200` (también cuando la firma falla: `ok: false` y `error`):

```json
{
  "template": "a4-1p", "sample_id": null, "doc_type_code": null, "expect": "signed", "profile_id": null,
  "stamp_style": "firma", "ok": true, "error": null, "duration_ms": 812, "pages_stamped": 1,
  "filename": "a4-1p.pdf", "pdf_base64": "JVBER…", "validation": { … },
  "certificate": {"id": null, "subject": "…", "source": "builtin"}
}
```

De `template`, `sample_id` y `doc_type_code` solo uno no es `null`; `stamp_style` es el estilo efectivo (`firma`,
`visto_bueno`, `solo_logo` o `recibido`); `certificate.source` es `builtin` (incluido, `id: null`) o
`tenant` (certificado de prueba de la entidad).

`GET /api/admin/test-templates` lista las plantillas incluidas (`"source": "builtin"`) y el
certificado incluido (`certificate`). Con `?tenant={tenant_ref}` agrega al final los tipos de
documento de esa entidad con plantilla DOCX (`"source": "doc_type"`, `id` = código, `pages: null`) y sus
PDF de prueba sin tipo (`{"id", "name", "description", "pages", "size_bytes", "expect": "signed", "source":
"tenant", "profile_id", "stamp_style"}`) y llena `tenant_certificates`: `[{"id", "subject",
"not_after"}]`, sus certificados de prueba activos (sin `?tenant`, `[]`).

### Firmar un PDF subido con certificado de prueba: `POST /api/admin/test-sign-pdf`

Módulo **Firmar** de la consola, opción «Certificado de prueba»: firma en el servidor un PDF subido
por el administrador solo para ver dónde queda el sello, y valida el resultado (sin auditoría, nada
se guarda). Las firmas reales se hacen con el agente local del usuario.

```json
{
  "pdf_base64": "JVBER… o data:application/pdf;base64,JVBER…",
  "filename": "oficio.pdf",
  "tenant": "<uuid o slug opcional>",
  "certificate_id": "<uuid opcional>",
  "logo_png_base64": "<PNG opcional>",
  "profile_id": "<uuid opcional>",
  "stamp_style": "recibido",
  "stamp_x": 120, "stamp_y": 300,
  "page_mode": "first", "pages": [1],
  "motivo": "Prueba", "cargo": "Jefe de área", "lugar": "Lima"
}
```

- **PDF** (obligatorio): base64 o URL `data:`; ≤ 20 MB, legible y con páginas (si no → 422).
  `filename` por defecto `documento.pdf` (se agrega `.pdf` si falta).
- **`tenant`** (UUID o slug de la entidad; inexistente → 404): habilita sus logos y sus
  certificados de prueba.
- **Certificado**: `certificate_id` debe ser un [certificado de prueba](#certificados-de-prueba)
  activo de `tenant` (requiere `tenant`, si no → 422; real, de otra entidad o desactivado → 403;
  inexistente → 404). Sin él: el certificado de prueba activo más reciente de la entidad; sin
  `tenant` o si no tiene, el incluido (`test/pki/fir.p12`). Si tiene [clave](#clave-del-certificado), va en
  `certificate_key`.
- **Perfil**: `profile_id` global o de un sistema de `tenant` (otro → 403; inexistente → 404).
  Sin perfil: `stamp_style` (`firma`, `visto_bueno`, `solo_logo`, `recibido`; otro → 422) y los
  valores por defecto de `/api/sign` (`motivo` «Prueba de firma», `page_mode` `all`).
- **Posición y páginas**: `stamp_x`, `stamp_y`, `page_mode` (`first`, `last`, `all`, `list`; otro
  → 422) y `pages`, con el mismo significado que en [`/api/sign`](#post-apisign); con perfil, los
  vacíos/cero toman los del perfil. `motivo`, `cargo` y `lugar` igual.
- **Logo**: `logo_png_base64` (PNG ≤ 512 KB y ≤ 2000 px, validado como los logos guardados; inválido
  → 422; solo para esta firma, nunca se guarda) > `logo_url` del perfil > logo de la entidad del
  tipo efectivo > logo por defecto del servidor.

Respuesta `200` una vez hecha la prueba (también si la firma falla: `ok: false` y `error`):

```json
{
  "ok": true, "error": null, "filename": "oficio.pdf", "pdf_base64": "JVBER…",
  "pages_stamped": 1, "stamp_style": "recibido", "duration_ms": 640,
  "certificate": {"id": null, "subject": "…", "source": "builtin"},
  "logo_source": "upload",
  "validation": { … }
}
```

`certificate.source`: `builtin` (`id: null`) o `tenant`. `logo_source`: `upload`, `tenant`,
`default` o `profile` (el perfil trae `logo_url`). `validation` tiene la forma de
`POST /api/validate` (`null` si no firmó).

### Validar un PDF subido: `POST /api/admin/validate-pdf`

Body `{"pdf_base64": "…"}` (base64 o URL `data:`; ≤ 20 MB, PDF legible; si no → 422). Responde lo
mismo que `POST /api/validate` (`{"valid", "count", "message", "signatures": [...]}`), con las
anclas de confianza y la TSL del servidor: una firma hecha con un certificado de prueba aparece como
no confiable, como es de esperar. Un PDF sin firmas → `count: 0`.

---

## Logos del sistema (2.x)

Cada sistema (API key) guarda sus propios logos PNG, uno por tipo: `firma`, `visto_bueno`,
`solo_logo`, `recibido` y `membrete`. Al firmar (`/api/sign`, `/api/sign-membrete`, `test-sign` y
sesiones DNIe), si ni la petición ni el perfil traen `logo_url`, se usa el logo del sistema del tipo
efectivo: `membrete` en `/api/sign-membrete`; si no, el `stamp_style` efectivo (sin estilo:
`visto_bueno` si `visto_bueno = true`, si no `firma`). Sin logo de ese tipo en el sistema se usa el
de su [entidad](#logos-de-la-entidad) y, si tampoco hay, el del servidor.
En las sesiones DNIe se resuelve al crear la sesión y viaja al agente en
`options.logo_png_base64` (junto con `options.stamp_style`).

Requieren el JWT de administrador. `{key_id}` acepta el UUID o el slug de la key.
Validación (`400 {"detail": "…"}`): PNG legible, máximo 512 KB y 2000 px por lado; tipo
desconocido también es 400. Key inexistente: 404. Subir a una key revocada: 409.

Formato de un logo:

```json
{
  "kind": "firma",
  "content_type": "image/png",
  "size_bytes": 18234,
  "width": 600,
  "height": 240,
  "sha256": "<hex>",
  "updated_at": "2026-11-13T10:00:00.123456+00:00"
}
```

| Método y ruta                                 | Respuesta                                                                       |
| --------------------------------------------- | ------------------------------------------------------------------------------- |
| `GET /api/admin/keys/{key_id}/logos`          | `200 {"logos": [ … ], "tenant_logos": [ … ]}`: los tipos subidos (orden de arriba) y los que hereda de su entidad (`[]` sin entidad). |
| `GET /api/admin/keys/{key_id}/logos/{kind}`   | `200` el logo + `"png_base64"`; `404 Logo no encontrado`.                       |
| `PUT /api/admin/keys/{key_id}/logos/{kind}`   | Body `{"png_base64": "…"}` (también `data:image/png;base64,…`). `200` el logo.  |
| `DELETE /api/admin/keys/{key_id}/logos/{kind}`| `204`; `404 Logo no encontrado`.                                                |

Cada sistema también puede leer **sus propios** logos con su API key, para los clientes que estampan
del lado del usuario (p. ej. Firma Perú):

| Método y ruta           | Auth    | Respuesta                                                                        |
| ----------------------- | ------- | -------------------------------------------------------------------------------- |
| `GET /api/logos/{kind}` | sistema | `200` el PNG del sistema o, si no tiene, el de su entidad (`Content-Type: image/png`, `ETag` = sha256); `404`; tipo inválido 400. |

Tabla `system_logos` (esquema `0007`); se borran con la key.

---

## Entidades (2.x)

El mismo tramitedoc sirve a varias entidades (cada SGD y los sistemas que solo firman), y **cada
entidad tiene su propio Zitadel**. Una entidad registra ese Zitadel; sus sistemas (API keys) y sus
certificados del servidor le pertenecen:

```
entidad ── issuer, audiences, dni_claim
  ├── logos               ── los heredan sus sistemas
  ├── plantillas de prueba ── PDF del SGD + su guía (perfil o estilo)
  ├── sistemas (API keys) ── logos, perfiles, dominios
  └── certificados .pfx   ── solo para usuarios de esa entidad (o de prueba: solo para la consola)
```

- **El token del usuario se valida con el Zitadel de la entidad de la key** (discovery y JWKS en
  caché por issuer). Un token de otra entidad (o del Zitadel global) responde 401, aunque tenga el
  mismo `sub` o DNI.
- **Certificados aislados**: un usuario solo ve (`GET /api/certificates`) y usa los certificados de
  su entidad; los de otra responden 403 `El certificado no pertenece al usuario`.
- **Entidad desactivada** (`is_active: false`): sus sistemas no pueden firmar con usuario (403).
- **Compatibilidad**: las keys y certificados sin entidad (`tenant_id` ausente) siguen con el
  `zitadel.issuer` global, como antes. La consola de administración usa siempre el Zitadel global
  (el del administrador general).
- En el Zitadel de la entidad: una app para el sistema (su client id va en `audiences`) y, en cada
  usuario, el metadato del DNI (`dni_claim`, por defecto `dni`).

Requieren el JWT de administrador. `{tenant_ref}` acepta el UUID o el slug.

| Método y ruta | Cuerpo / respuesta |
| --- | --- |
| `POST /api/admin/tenants` | `{"name", "issuer", "audiences": [..], "dni_claim"?}` → 201 la entidad |
| `GET /api/admin/tenants` | `{"tenants": [..], "total"}`, por nombre |
| `GET /api/admin/tenants/{tenant_ref}` | la entidad; 404 |
| `PATCH /api/admin/tenants/{tenant_ref}` | `name`, `issuer`, `audiences`, `dni_claim`, `is_active`, `logo_label` |
| `DELETE /api/admin/tenants/{tenant_ref}` | 204; 409 si todavía tiene sistemas o certificados (sus logos y plantillas de prueba se borran con ella) |

```json
{
  "id": "…", "slug": "…", "name": "GORE Ayacucho",
  "issuer": "https://auth.regionayacucho.gob.pe", "audiences": ["<client id del SGD>"],
  "dni_claim": "dni", "is_active": true, "logo_label": false,
  "created_at": "…", "updated_at": "…"
}
```

Validación (422): `issuer` `https://` (http solo para `localhost`; se guarda sin barra final),
`audiences` con al menos un valor (sin audiencia cualquier app de ese Zitadel podría firmar) y
`name` único (409).

Asignación:

- **Keys**: `tenant_id` (UUID o slug) en `POST /api/admin/keys` y `PATCH /api/admin/keys/{id}`
  (`null` la desvincula); `GET /api/admin/keys?tenant_id=…` filtra. CLI:
  `create-key --name SGD --require-signer --tenant <slug>`. Las respuestas traen `tenant_id`
  (UUID) solo si la key tiene entidad.
- **Certificados**: `tenant_id` en `POST` y `PATCH /api/admin/certificates…` (`null` = Zitadel
  global); `GET /api/admin/certificates?tenant_id=…` filtra.

Tabla `tenants` y columnas `tenant_id` en `api_keys` y `server_certificates` (esquema `0008`, con
`ON DELETE RESTRICT`).

### Logos de la entidad

Los mismos tipos, formato y validación que los [logos del sistema](#logos-del-sistema-2x) (PNG,
≤ 512 KB, ≤ 2000 px; inválido o tipo desconocido → 400). Un sistema sin logo propio de un tipo usa
el de su entidad, al firmar (`/api/sign`, `/api/sign-membrete`, sesiones DNIe, `test-sign`) y en
`GET /api/logos/{kind}`. Precedencia: `logo_url`/logo de la petición o del perfil > logo del sistema
> logo de la entidad > logo del servidor.

| Método y ruta | Respuesta |
| --- | --- |
| `GET /api/admin/tenants/{tenant_ref}/logos` | `200 {"logos": [ … ]}`, en el orden de los tipos |
| `PUT /api/admin/tenants/{tenant_ref}/logos` | El logo de la institución: el mismo PNG para los cinco tipos, sin su margen transparente. Body `{"png_base64"}`; `200 {"logos": [ … ]}`; 409 si la entidad está desactivada |
| `DELETE /api/admin/tenants/{tenant_ref}/logos` | Quita los de todos los tipos: 204; 404 si no había |
| `GET /api/admin/tenants/{tenant_ref}/logos/{kind}` | `200` el logo + `"png_base64"`; 404 |
| `PUT /api/admin/tenants/{tenant_ref}/logos/{kind}` | Body `{"png_base64"}` (también `data:image/png;base64,…`); `200` el logo; 409 si la entidad está desactivada |
| `DELETE /api/admin/tenants/{tenant_ref}/logos/{kind}` | 204; 404 |

Tabla `tenant_logos` (esquema `0009`).

**«| Firma Digital» junto al logo**: con `logo_label: true` en la entidad (`PATCH /api/admin/tenants/{tenant_ref}`,
esquema `0015`), el motor dibuja una barra y «Firma Digital» a la derecha del logo en los sellos `firma` que usan
el logo de la entidad (no con `logo_url`, un logo propio del sistema ni el del servidor). El sello crece hacia la
izquierda. En las sesiones viaja como `options.logo_label`; los agentes que no la conocen firman sin el rótulo.

### Plantillas de prueba de la entidad

PDF de ejemplo (p. ej. las plantillas del SGD de la entidad), cada uno con su guía: un perfil de
firma o un estilo de sello. Se usan en `test-sign` con `sample_id`.

| Método y ruta | Cuerpo / respuesta |
| --- | --- |
| `GET /api/admin/tenants/{tenant_ref}/samples` | `{"samples": [ … ], "total"}`, por nombre |
| `POST /api/admin/tenants/{tenant_ref}/samples` | `{"name", "description"?, "pdf_base64", "filename"?, "profile_id"?, "stamp_style"?, "doc_type_code"?}` → 201 la plantilla |
| `GET /api/admin/tenants/{tenant_ref}/samples/{sample_id}` | la plantilla + `"pdf_base64"`; 404 |
| `PATCH /api/admin/tenants/{tenant_ref}/samples/{sample_id}` | `name`, `description`, `profile_id`, `stamp_style` y `doc_type_code` (`null` los quita) |
| `DELETE /api/admin/tenants/{tenant_ref}/samples/{sample_id}` | 204; 404 |

```json
{
  "id": "…", "tenant_id": "…", "name": "Oficio", "description": "Plantilla del SGD",
  "filename": "Oficio.pdf", "pages": 2, "size_bytes": 48211, "sha256": "<hex>",
  "profile_id": "<uuid o null>", "stamp_style": "recibido", "doc_type_code": "OFI",
  "created_at": "…", "updated_at": "…"
}
```

Validación (422): `name` requerido y único en la entidad (409), `pdf_base64` en base64 (también
`data:application/pdf;base64,…`) de un PDF legible de máximo 10 MB, `profile_id` global o de un
sistema de la entidad, `stamp_style` uno de `firma`, `visto_bueno`, `solo_logo`, `recibido`.
`filename` por defecto `<name>.pdf`. `stamp_style` solo se usa en las pruebas cuando no hay perfil.
Si se borra el perfil, la plantilla queda sin perfil. Tabla `tenant_samples` (esquema `0009`).

`doc_type_code` (esquema `0011`) vincula el PDF a un tipo de documento del
[catálogo del SGD](#plantillas-del-sgd-2x): debe existir en el catálogo de la entidad (422 `El SGD no
tiene ese tipo de documento`) y cada tipo tiene a lo sumo un PDF de prueba por entidad (409 `Ese tipo
ya tiene un PDF de prueba`); `null` lo desvincula. Desde el esquema `0013` la guía es del
tipo: la del PDF vinculado no se usa.

### Certificados de prueba

Un [certificado del servidor](#certificados-en-el-servidor-2x) con `"is_test": true` sirve **solo**
para las pruebas de la consola (`test-sign`) de los sistemas de su entidad:

- Debe tener entidad (`tenant_id`); sin ella → 422 `Un certificado de prueba debe pertenecer a una entidad`.
- Al subirlo no se exige que su cadena sea de confianza (suelen venir de una CA de prueba).
- **Nunca firma documentos reales**: no aparece en `GET /api/certificates` y `POST /api/sign` con su
  `certificate_id` responde 403 (`Es un certificado de prueba: …`).
- `PATCH … {"is_test": false}` lo convierte en real solo si pasa las comprobaciones de una subida
  normal (vigencia, confianza y revocación).
- `GET /api/admin/certificates?is_test=true|false` filtra (se combina con `tenant_id`).
- `POST /api/admin/tenants/{tenant_ref}/test-certificates` `{"dni": "12345678", "certificate_key": "…", "replace"?: false}` (admin) → 201 con el certificado:
  la API **genera** uno para ese [usuario del SGD](#put-apisgdusers), con el DNI y «PRUEBA <nombre>» como titular
  (así el sello no pasa por una firma real), válido un año. Lo emite una CA de un solo uso en la que nadie confía, por
  lo que nunca puede pasar a real. Ni el `.pfx` ni su contraseña salen de la API. 404 si no hay un usuario con ese
  DNI, 422 si no son 8 dígitos o falta la [clave](#clave-del-certificado), 409 si ya tiene uno de prueba vigente y activo.
  Con `replace: true` no hay 409: crea el nuevo y borra los **generados** antes para ese usuario en la entidad (los
  `.pfx` subidos no se tocan).

---

## Sincronización con el SGD (2.x)

El SGD de cada entidad es interno (no se expone a internet), así que es él quien **empuja** su estado
a tramitedoc y gestiona los certificados de su entidad con su **API key de sistema**
(`Authorization: Bearer tda_…`, la misma autenticación que `POST /api/sign`).

- Key inválida, revocada o expirada → 401 `API key inválida o inactiva`.
- Key sin entidad (legada) → 403 `La credencial no pertenece a una entidad`.
- Entidad desactivada → 403 `La entidad "<nombre>" está desactivada`.
- Los cambios quedan en la [auditoría](#auditoría); los envíos periódicos sin novedades, no.

### `PUT /api/sgd/status`

Guarda (reemplaza) el último estado del sistema (tabla `sgd_status`, una fila por key, esquema `0010`)
y responde lo que tramitedoc tiene para él. La IP del llamador (primer `X-Forwarded-For`,
`X-Real-IP` o el par TCP) se guarda como `remote_ip`.

```json
{
  "version": "2.3.0",
  "app_url": "https://sgd.entidad.gob.pe",
  "checks": { "db": "ok", "storage": { "ok": true } }
}
```

| Campo     | Tipo   | Reglas                                                                      |
| --------- | ------ | --------------------------------------------------------------------------- |
| `version` | string | Opcional (por defecto `""`), ≤ 200 caracteres.                              |
| `app_url` | string | URL `http://` o `https://` con host, o `""` (por defecto); ≤ 2048 caracteres. |
| `checks`  | object | Cualquier objeto JSON (por defecto `{}`), ≤ 16 KB serializado.              |

Errores: 422 si `checks` no es un objeto, pesa más de 16 KB, o `app_url` no es válida.

Respuesta 200:

```json
{
  "tenant": { "id": "…uuid…", "slug": "k3j9x0q2m8w1z5r7t4", "name": "Gobierno Regional" },
  "key": { "id": "…uuid…", "name": "SGD" },
  "logos": [
    { "kind": "firma", "source": "system" },
    { "kind": "membrete", "source": "tenant" }
  ],
  "certificates": { "total": 3, "active": 2, "expiring_30d": 1 },
  "server_time": "2026-11-25T15:04:05.123456+00:00"
}
```

- `logos`: el logo **efectivo** de cada tipo que exista, en el orden `firma`, `visto_bueno`,
  `solo_logo`, `recibido`, `membrete`; `system` (propio del sistema) gana sobre `tenant` (heredado
  de la entidad). Los PNG se leen con `GET /api/logos/{kind}`.
- `certificates`: certificados **reales** (no de prueba) de la entidad: `total`, `active`
  (`is_active`) y `expiring_30d` (activos, aún vigentes, que vencen en los próximos 30 días).

### `PUT /api/sgd/users`

```json
{ "users": [ { "dni": "12345678", "full_name": "PEREZ GOMEZ JUAN" } ] }
```

Reemplaza los usuarios de la entidad de la key: agrega, actualiza el nombre y borra los que no vienen (sus
certificados se conservan). De 1 a 20 000; `dni` de 1 a 20 letras o números, sin repetir; `full_name` hasta 200
caracteres. 200 `{"total", "changed"}`; 422 si la lista está vacía o no es válida. No da ni quita permiso para
firmar: eso lo decide el DNI verificado por el Zitadel de la entidad.

`GET /api/admin/tenants/{tenant_ref}/users` (admin) → `{"users": [{"dni", "full_name", "updated_at"}], "total"}`,
por nombre. `holder_name` de un certificado es el usuario de su entidad con el mismo DNI, o `null`.

### `GET /api/sgd/certificates`

Certificados reales de la entidad de la key (los de prueba nunca aparecen), del más reciente al más
antiguo, con el mismo formato que `GET /api/admin/certificates`:

```json
{ "certificates": [ { "id": "…", "name": "…", "subject": "…", "issuer": "…", "serial": "…",
  "dni": "…", "holder_name": "…", "not_before": "…", "not_after": "…", "allowed_subjects": [], "tenant_id": "…",
  "is_test": false, "is_active": true, "created_at": "…", "last_used_at": null } ], "total": 1 }
```

### `POST /api/sgd/certificates`

```json
{ "name": "Firma del Gerente", "pfx_base64": "MIIK…", "password": "…", "allowed_subjects": ["<sub>"],
  "certificate_key": "<clave opcional>" }
```

Mismas comprobaciones y cifrado que la subida del administrador (vigencia, cadena de confianza,
revocación; `.pfx` + contraseña sellados con `CERT_MASTER_KEY`). La entidad es siempre la de la key
e `is_test` siempre `false` (`tenant_id`/`is_test` del body se ignoran). 201 con el certificado;
422 si falta `name`/`pfx_base64`, no es base64 o el `.pfx` no abre; 403 si no es de confianza,
está vencido o revocado; 409 si ya está registrado; 503 sin `CERT_MASTER_KEY`.

### `PATCH /api/sgd/certificates/{id}`

`{"name"?, "is_active"?, "allowed_subjects"?, "certificate_key"?}` → el certificado actualizado. Solo esos campos: la
entidad y el tipo no cambian.

### `DELETE /api/sgd/certificates/{id}` → 204

En `PATCH` y `DELETE`, un certificado de otra entidad, uno de prueba o un id inexistente responden
igual: 404 `Certificado no encontrado`.

### `/api/sgd/test-certificates` (key de sistema)

Los certificados de prueba de la entidad, los mismos que ve la consola. Van aparte de los reales y nunca firman documentos.

- `GET` → `{"certificates": […], "total"}`, activos o no.
- `POST` `{"dni", "certificate_key", "replace"?}` → 201: genera uno, como `POST /api/admin/tenants/{ref}/test-certificates`.
- `PATCH …/{id}` `{"name"?, "is_active"?, "certificate_key"?}` y `DELETE …/{id}` → 204. Uno real, de otra entidad o
  inexistente → 404 `Certificado no encontrado`.

### `GET /api/admin/tenants/{tenant_ref}/sgd-status` (admin)

Con JWT de administrador. Lo último que reportó cada sistema de la entidad (UUID o slug) que haya
reportado, del más reciente al más antiguo; `[]` si ninguno. 404 si la entidad no existe.

```json
{
  "systems": [
    {
      "key_id": "…uuid…", "key_name": "SGD", "version": "2.3.0",
      "app_url": "https://sgd.entidad.gob.pe", "checks": { "db": "ok" },
      "remote_ip": "203.0.113.9", "reported_at": "2026-11-25T15:04:05.123456+00:00"
    }
  ]
}
```

---

## Plantillas del SGD (2.x)

tramitedoc es la **fuente de verdad** de las plantillas DOCX de cada tipo de documento del SGD de la
entidad. El SGD (interno) empuja su catálogo y descarga las plantillas con su **API key de sistema**
(mismas reglas que [`PUT /api/sgd/status`](#sincronización-con-el-sgd-2x): 401 / 403 sin entidad o
entidad desactivada); la consola las gestiona con JWT de administrador. Tablas `sgd_document_types`
y `tenant_templates` (esquema `0011`); borrar la entidad las borra.

**Metadatos de plantilla** (`template`), iguales en todas las rutas:

```json
{ "code": "OFI", "sha256": "<hex>", "size_bytes": 18234, "filename": "Oficio.docx",
  "source": "console", "updated_at": "2026-11-25T15:04:05.123456+00:00" }
```

`source`: `console` (subida desde la consola) o `sgd` (importación inicial desde el SGD).

**DOCX válido** (422): `docx_base64` en base64 (también `data:…;base64,…`) de un ZIP (`PK\x03\x04`)
de máximo 10 MB cuyo directorio central contiene `word/document.xml`. Mensajes: `La plantilla debe
ser un documento Word (.docx)`, `La plantilla pesa N MB; el máximo es 10 MB`, `DOCX ilegible: el
archivo ZIP está dañado`, `La plantilla no es un DOCX: falta word/document.xml`. `filename`
opcional: se queda el nombre base (sin carpetas), termina en `.docx`; por defecto `<code>.docx`;
≤ 200 caracteres.

### `PUT /api/sgd/document-types` (key de sistema)

Reemplaza el catálogo de la entidad: inserta/actualiza los tipos listados y **borra** los no
listados (las plantillas de los tipos borrados se conservan como huérfanas).

```json
{ "types": [
  { "code": "OFI", "name": "Oficio", "group": "SAL", "active": true, "template_sha256": "<hex>" },
  { "code": "CAR", "name": "Carta", "template_sha256": null }
] }
```

| Campo             | Reglas                                                                          |
| ----------------- | ------------------------------------------------------------------------------- |
| `types`           | Requerido, ≤ 500 elementos, `code` sin repetir.                                 |
| `code`            | Requerido, 1–20 caracteres (sin espacios alrededor), sin `/` ni caracteres de control. |
| `name`            | Requerido, ≤ 200 caracteres; vacío → el `code`.                                 |
| `group`           | Opcional (por defecto `""`), ≤ 200 caracteres.                                  |
| `active`          | Opcional (por defecto `true`).                                                  |
| `template_sha256` | SHA-256 (64 hex) de la plantilla que tiene el SGD; `null`/ausente = no tiene.   |

Respuesta 200:

```json
{ "templates": [ { "code": "OFI", "sha256": "…", "size_bytes": 18234, "filename": "Oficio.docx",
                   "source": "console", "updated_at": "…" } ],
  "import": ["CAR"] }
```

- `templates`: las plantillas de tramitedoc para los códigos listados (el SGD compara `sha256` con
  la suya y descarga las distintas).
- `import`: códigos para los que el SGD informó `template_sha256` y tramitedoc no tiene plantilla
  (candidatos a la importación inicial).

### `GET /api/sgd/templates` (key de sistema)

Plantillas de los tipos que están en el catálogo (las huérfanas no aparecen), por código:

```json
{ "templates": [ { "code": "OFI", "sha256": "…", "size_bytes": 18234, "filename": "Oficio.docx",
  "source": "console", "updated_at": "…", "name": "Oficio",
  "guide": { "profile_id": null, "profile_name": null, "stamp_style": "visto_bueno" },
  "has_sample": true } ] }
```

`guide` es el sello de prueba del tipo (`null`: `firma`; `profile_*` siempre `null`); `has_sample` dice si se puede
pedir su `preview` (hay un PDF subido o un conversor de DOCX a PDF).

### `GET /api/sgd/templates/{code}` (key de sistema)

`{"code", "filename", "sha256", "docx_base64"}`; 404 `Plantilla no encontrada`.

### `PUT /api/sgd/templates/{code}` (key de sistema): importación inicial o actualización

`{"docx_base64", "filename"?}` → 201 con los metadatos (`source: "sgd"`). Solo si el código está en
el catálogo (404 `El SGD no tiene ese tipo de documento`) y tramitedoc **no** tiene plantilla para él
(409 `tramitedoc ya tiene una plantilla para este tipo: para reemplazarla envía base_sha256 (el de
la plantilla que descargaste)`).

**Actualización desde el SGD**: con `"base_sha256"` (el `sha256` de la plantilla que el SGD
descargó con `GET /api/sgd/templates/{code}`), reemplaza la de tramitedoc solo si sigue siendo esa
versión → 200 con los metadatos nuevos (`source: "sgd"`). Si la consola u otro sistema la cambió
entretanto, o tramitedoc no tiene plantilla para el tipo → 409 `La plantilla cambió en tramitedoc
desde que el SGD la descargó: descarga la versión actual y vuelve a aplicar el cambio`, sin cambiar
nada. `base_sha256` que no es un SHA-256 hex → 422. La comparación y el reemplazo son una sola
operación: dos actualizaciones simultáneas no se pisan.

### `GET /api/sgd/templates/{code}/pdf` (key de sistema)

El [PDF del tipo](#pdf-de-la-plantilla-y-guía-del-tipo-admin) **sin firmar** y con qué se dibujan sus sellos, para que el SGD
los coloque a escala sobre él: `{"code", "filename", "pages", "uploaded", "pdf_base64", "logos", "logo_label"}`. `uploaded`: es un PDF subido, no el generado. `logos` va por estilo
(`{"firma": {"png_base64", "width", "height"}, …}`; el del sistema o, si no tiene, el de la entidad; falta el estilo sin
logo) y `logo_label` dice si el sello `firma` lleva «| Firma Digital». Mismos errores que `preview`.

`PUT` `{"pdf_base64", "filename?"}` lo sube o reemplaza y `DELETE` (204) vuelve al generado: como las rutas de la consola.

### `GET|PUT|DELETE /api/sgd/logos` (key de sistema)

El logo de la institución y su rótulo, para gestionarlos desde el SGD. `GET` y `PUT` responden `{"logos", "logo_label"}` como
arriba. `PUT` acepta `png_base64`, `logo_label` o ambos (ninguno → 422); el PNG vale para todos los sellos. `DELETE` → 204 (404 sin logo).

### `POST /api/sgd/templates/{code}/preview` (key de sistema)

Firma de prueba (sin auditoría) del [PDF del tipo](#pdf-de-la-plantilla-y-guía-del-tipo-admin): el subido o el generado (404 `Plantilla no
encontrada`; 503 si el conversor no está configurado o no responde; 422 si no puede leer el DOCX), con el sello de su guía en la posición del tipo,
el certificado de prueba más reciente de la entidad **sin clave** o el incluido, y los logos del sistema/entidad.
El cuerpo se ignora. Respuesta 200 como [`test-sign-pdf`](#firmar-un-pdf-subido-con-certificado-de-prueba-post-apiadmintest-sign-pdf):
`{"ok", "error", "filename", "pdf_base64", "pages_stamped", "stamp_style", "duration_ms",
"certificate": {"id", "subject", "source": "builtin|tenant"}, "logo_source", "validation"}`.

### `GET /api/admin/tenants/{tenant_ref}/document-types` (admin)

```json
{
  "types": [
    { "code": "OFI", "name": "Oficio", "group": "SAL", "active": true,
      "sgd_template_sha256": "<hex o null>",
      "template": { "code": "OFI", "sha256": "…", "size_bytes": 18234, "filename": "Oficio.docx",
                    "source": "console", "updated_at": "…" },
      "in_sync": true,
      "guide": { "profile_id": null, "profile_name": null, "stamp_style": "visto_bueno" } }
  ],
  "orphans": [ { "code": "INF", "sha256": "…", "size_bytes": 9120, "filename": "INF.docx",
                 "source": "sgd", "updated_at": "…" } ],
  "catalog_updated_at": "2026-11-25T15:04:05.123456+00:00"
}
```

- `types`: el catálogo por código; `template`/`guide` son `null` si no hay.
- `in_sync`: hay plantilla y su `sha256` es igual a `sgd_template_sha256` (el SGD ya tiene esa versión).
- `orphans`: plantillas cuyo código ya no está en el catálogo.
- `catalog_updated_at`: último envío del catálogo (`null` si nunca hubo o está vacío).

### `PUT|GET|DELETE /api/admin/tenants/{tenant_ref}/templates/{code}` (admin)

- `PUT` `{"docx_base64", "filename"?}` → 200 los metadatos (`source: "console"`; reemplaza cualquier
  plantilla, también una importada del SGD). El código debe estar en el catálogo: 404 `El SGD no
  tiene ese tipo de documento`.
- `GET` → los metadatos + `"docx_base64"`; 404 `Plantilla no encontrada`.
- `DELETE` → 204 (también para huérfanas); 404 `Plantilla no encontrada`.

### PDF de la plantilla y guía del tipo (admin)

Las pruebas de un tipo firman el PDF subido para él (normalmente la plantilla con las guías dibujadas) o,
si no hay, el generado desde su DOCX.

- `GET /api/admin/tenants/{tenant_ref}/templates/{code}/pdf` → `{"code", "filename", "pages",
  "docx_sha256", "pdf_base64"}`. Con un PDF subido devuelve ese (`docx_sha256: null`). Si no, la primera vez se convierte con Gotenberg (`converter.url`) y se guarda
  (tabla `tenant_template_pdfs`, esquema `0013`); se vuelve a convertir cuando cambia la plantilla. Los
  campos `${…}` salen sin rellenar. 404 `Plantilla no encontrada`; 503 sin conversor o si no responde;
  422 si no puede leer el DOCX.
- `PUT …/templates/{code}/pdf` `{"pdf_base64", "filename"?}` → `{"filename", "pages", "size_bytes", "sha256",
  "updated_at"}` (los mismos datos que `pdf` en `document-types`, `null` si no hay). Sube o reemplaza el PDF
  del tipo, tenga o no DOCX. 404 tipo fuera del catálogo; 422 no es un PDF o supera 10 MB. Se guarda como
  plantilla de prueba de la entidad vinculada al tipo. `DELETE` → 204 (vuelve al generado); 404 si no había.
- `PUT /api/admin/tenants/{tenant_ref}/document-types/{code}/guide` `{"stamp_style"}` →
  `{"guide": {"profile_id": null, "profile_name": null, "stamp_style"} | null}`. El sello con el que se firman
  las pruebas del tipo (tabla `doc_type_guides`); `null` = `firma`. Se dibuja en la
  [posición del tipo para ese sello](#posición-de-los-sellos-por-tipo-2x), o en la posición por defecto si no
  tiene. Los tipos ya no usan perfiles: con `profile_id` → 422. `stamp_style` conocido (422), tipo del catálogo (404).

---

## Posición de los sellos por tipo (2.x)

Cada entidad fija **dónde va cada sello** en los documentos de cada tipo de su catálogo: una fila por
tipo y estilo (`firma`, `visto_bueno`, `solo_logo`, `recibido`) con `page_mode`/`pages` y
`stamp_x`/`stamp_y` (fracciones de la página, 0–1). La editan el SGD (key de sistema) y la consola
(admin); los dos escriben aquí, así que no hay nada que replicar.

**Al firmar**: si `POST /api/sign` o `POST /api/sign-sessions` traen `doc_type_code` y la key es de
una entidad, se busca el sello del tipo para el estilo de la petición (`stamp_style`; si falta,
`visto_bueno: true` → `visto_bueno`, si no `firma`):

- Sin fila para ese tipo y estilo: no cambia nada.
- `locked: false`: completa la posición si la petición no trae una (`stamp_x` y `stamp_y` en `0`) y
  las páginas si no trae `page_mode`.
- `locked: true`: la posición y las páginas del tipo mandan sobre las de la petición.
- Se aplica antes del perfil (`profile_id`), que completa lo que quede vacío. El membrete no tiene
  posición.
- `doc_type_code` vacío se ignora; inválido (> 20 caracteres, `/` o caracteres de control) o con
  una key sin entidad → 422.

**Versiones**: cada fila tiene `version` (1 al crearla, +1 en cada cambio). Quien edita envía la
`version` que leyó; si otro la cambió entretanto → 409 `La posición del sello cambió desde que se
leyó: vuelve a cargarla`. Sin `version`, el `PUT` crea o sobrescribe.

Fila:

```json
{ "code": "OFI", "stamp_style": "firma", "page_mode": "last", "pages": [],
  "stamp_x": 0.6, "stamp_y": 0.12, "locked": true, "version": 3,
  "updated_by": "sgd:<key id> | console:<sub del admin>", "updated_at": "…" }
```

| Ruta | Credencial | Qué hace |
| --- | --- | --- |
| `GET /api/sgd/stamps` | key de sistema | `{"stamps": [...]}` de su entidad, por tipo y estilo |
| `PUT /api/sgd/document-types/{code}/stamps/{style}` | key de sistema | Crea o cambia (200 la fila) |
| `DELETE /api/sgd/document-types/{code}/stamps/{style}` | key de sistema | 204; 404 si no había |
| `GET /api/admin/tenants/{tenant_ref}/stamps` | admin | Igual que la del SGD |
| `PUT /api/admin/tenants/{tenant_ref}/document-types/{code}/stamps/{style}` | admin | Crea o cambia |
| `DELETE /api/admin/tenants/{tenant_ref}/document-types/{code}/stamps/{style}` | admin | 204; 404 si no había |

Cuerpo del `PUT`: `{"page_mode", "stamp_x", "stamp_y", "pages"?, "locked"?, "version"?}`.
`page_mode` es `first`, `last`, `all` o `list` (con `list`, `pages` de 1 a 50 páginas desde la 1;
con los demás, `pages` se ignora). El tipo debe estar en el catálogo (404 `El SGD no tiene ese tipo
de documento`); datos inválidos → 422. Las filas se borran con la entidad, no con el tipo.

Pendiente: posición dinámica (ubicar la firma junto a un texto de la plantilla, p. ej.
`DOCUMENTO FIRMADO DIGITALMENTE POR:`), con la posición fija como respaldo.

## Códigos de error

| HTTP | `detail`                                                                     | Causa                                                                        |
| ---- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| 401  | `API key inválida o inactiva`                                                | Token ausente, incorrecto, revocado o expirado.                              |
| 403  | `Dominio '<dominio>' no permitido para esta API key`                         | Key con `check_domains=true` y el dominio del `pfx_url` no está en la lista. |
| 403  | `La key requiere validación de dominio pero pfx_url no tiene dominio válido` | `check_domains=true` pero el `pfx_url` no tiene un dominio parseable.        |
| 404  | `Key no encontrada`                                                          | El `key_id` no existe.                                                       |
| 409  | `No se puede modificar una key revocada`                                     | Intentar actualizar/agregar dominio a una key inactiva.                      |
| 403  | `El perfil de firma no pertenece a esta API key`                             | `profile_id` de otra key.                                                    |
| 403  | `Es un certificado de prueba: …`                                             | `certificate_id` de un [certificado de prueba](#certificados-de-prueba) en una firma real. |
| 403  | `… requiere iniciar sesión con segundo factor` (`code: mfa_required`)        | Certificado del servidor sin segundo factor; ver [step-up](#reautenticación-requerida-step-up-rfc-9470). |
| 403  | `El inicio de sesión es antiguo…` (`code: reauth_required`)                  | Certificado del servidor con login antiguo; ver [step-up](#reautenticación-requerida-step-up-rfc-9470). |
| 404  | `Perfil de firma no encontrado`                                              | `profile_id` inexistente (al firmar o en `/api/admin/profiles/*`).           |
| 409  | `Ya existe un perfil de firma llamado …`                                     | Nombre de perfil repetido para la misma key (o entre los globales).          |
| 422  | detalle de validación                                                        | Body inválido (campos faltantes o mal formateados).                          |
| 500  | mensaje del error                                                            | Error en la firma (PFX inválido, PDF corrupto, timeout, etc.).               |

---

## Auditoría

Todo queda en la tabla `sign_audit`: las **firmas** (`kind = signature`) y los demás **eventos** (`kind = event`).

`GET /api/admin/audit` sin `kind` devuelve solo firmas, como la 1.x. Con `kind` añade `total` y admite:

| Parámetro   | Valores                                                                  |
| ----------- | ------------------------------------------------------------------------ |
| `kind`      | `signature`, `event` o `all`                                             |
| `tenant_id` | UUID de la entidad                                                       |
| `action`    | Una acción exacta                                                        |
| `success`   | `true` o `false`                                                         |
| `q`         | Texto en quién, qué, sistema, entidad, error, hash… (sin distinguir mayúsculas) |

### Eventos

Cada escritura REST o de `AdminService` (gRPC): `tenant.*`, `key.*`, `certificate.*`, `template.*`, `stamp.*`,
`sample.*`, `profile.*`, `users.sync`, `session.create` y `test.sign`; y `sign_document`, `sign_membrete_document` o
`agent_receipt` cuando se rechazan antes de firmar. Una ruta de escritura sin nombre propio queda como `other`.
Además de los campos comunes traen:

- `actor`: `{"type": "admin" | "system" | "signer", "sub", "name", "email", "dni"}`; `null` si alguien con sesión pero
  sin el rol `admin` lo intentó.
- `target`: `{"type", "id", "name"}`, con el nombre que tenía entonces (se conserva aunque se borre).
- `detail`: dominio, tipo de sello, archivo…; `fields`: nombres de los campos enviados en un `PATCH`, nunca sus valores.
- `tenant_id` y `tenant_name` (también en las firmas de un sistema con entidad).

No se registran las lecturas ni validaciones, las peticiones sin credencial válida (401), los envíos periódicos del SGD
(`status`, `document-types` y `users` sin cambios) ni los inicios de sesión, que lleva Zitadel.

### Firmas

| Campo           | Descripción                                   |
| --------------- | --------------------------------------------- |
| `action`        | `sign_document` o `sign_membrete_document`    |
| `pfx_domain`    | Dominio del servidor PFX (no la URL completa) |
| `pdf_hash`      | SHA-256 del PDF firmado resultante            |
| `pages_stamped` | Número de páginas firmadas                    |
| `success`       | `true` si la firma fue exitosa                |
| `error`         | Mensaje de error si falló                     |
| `ts`            | Timestamp de la operación                     |

Campos de la 2.x, presentes solo cuando existen: `signer` (usuario de Zitadel: `sub`, `name`,
`email`, `dni`, `mfa`), `cert_subject` y `cert_serial` (certificado de la firma), `client_ip`
(primer `X-Forwarded-For`, `X-Real-IP` o el par TCP) y `session_id` (firma con DNIe).

---

## Certificados en el servidor (2.x)

Para usuarios de Zitadel. Un administrador sube el `.pfx`; la API lo guarda **cifrado** (AES-256-GCM
con `CERT_MASTER_KEY`, 32 bytes en base64, solo por variable de entorno; sin ella la función está
apagada y responde 503). Al subirlo y en cada firma comprueba que esté vigente, que su cadena llegue
a una raíz de confianza y que no esté revocado (OCSP/CRL; si la revocación no se puede consultar se
permite y queda en el log).

| Método | Ruta | Quién | Qué |
| --- | --- | --- | --- |
| `POST` | `/api/admin/certificates` | admin | `{"name", "pfx": "<base64>", "password", "allowed_subjects": [], "tenant_id"?, "is_test"?, "certificate_key"?}` → 201 |
| `GET` | `/api/admin/certificates` | admin | `{"certificates": [...], "total"}`; `?tenant_id=` filtra por [entidad](#entidades-2x), `?is_test=` por [prueba](#certificados-de-prueba) |
| `GET`/`PATCH`/`DELETE` | `/api/admin/certificates/{id}` | admin | `PATCH`: `name`, `allowed_subjects`, `is_active`, `tenant_id`, `is_test`, `certificate_key` |
| `GET` | `/api/certificates` | sistema + `X-Signer-Token` | Certificados que ese usuario puede usar |

La respuesta nunca incluye el `.pfx`, la contraseña ni la clave (`has_key` dice si tiene). Un usuario puede usar un certificado si es de
**su misma entidad** y su **DNI es el del certificado** o si su `sub` de Zitadel está en `allowed_subjects` (p. ej. un
certificado institucional).

Para firmar, el sistema llama a `POST /api/sign` con `"certificate_id": "<uuid>"` (sin `pfx_url`) y
el `X-Signer-Token` del usuario. Además de lo anterior, el usuario debe haber entrado **con segundo
factor** (`amr`) hace como máximo `certificates.max_auth_age_secs` (3600 s por defecto) y, si el certificado tiene
[clave](#clave-del-certificado), escribirla. `GET /api/certificates` no
exige segundo factor (solo lista).

### Clave del certificado

Quien registra o genera un certificado puede protegerlo con una clave (`certificate_key`, de 8 a 128 caracteres;
obligatoria al generar uno de prueba). La base de datos solo guarda su hash **Argon2id** (19 MiB, 2 pasadas, sal
aleatoria): no se puede recuperar, solo cambiar con `PATCH`, que también desbloquea el certificado.

Es un control de la API antes de firmar; el cifrado del `.pfx` sigue dependiendo de `CERT_MASTER_KEY`.

Cada firma con él (`/api/sign`, `/api/sign-membrete`, `test-sign`, `test-sign-pdf`) la lleva en `certificate_key`. Se
comprueba después del segundo factor y de que el certificado sea del usuario. Si no, 403 con `detail` y `code`:

| `code` | Causa | Qué hacer |
| --- | --- | --- |
| `certificate_key_required` | Tiene clave y no se envió | Pedirla y repetir |
| `certificate_key_invalid` | No es correcta; `detail` dice cuántos intentos quedan | Pedirla otra vez |
| `certificate_key_locked` | 5 incorrectas seguidas | Esperar 15 minutos o que el administrador ponga otra |

El sistema no debe guardar la clave: se pide en cada firma. Los certificados sin clave firman como antes.

### Reautenticación requerida (step-up, RFC 9470)

Si falta el segundo factor o el inicio de sesión es antiguo, la API responde **403** con un código
legible por máquina en el body y un desafío `WWW-Authenticate` (RFC 9470/RFC 6750):

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="El inicio de sesion es antiguo: vuelva a iniciar sesion para firmar", max_age=3600
Content-Type: application/json

{"detail": "El inicio de sesión es antiguo: vuelva a iniciar sesión para firmar", "code": "reauth_required"}
```

| `code` | `detail` | Causa |
| --- | --- | --- |
| `mfa_required` | `Firmar con un certificado del servidor requiere iniciar sesión con segundo factor` | El token del usuario no tiene segundo factor en `amr`. |
| `reauth_required` | `El inicio de sesión es antiguo: vuelva a iniciar sesión para firmar` | `auth_time` falta o es más antiguo que `max_age` segundos. |

- `max_age` es `certificates.max_auth_age_secs`.
- `error_description` repite el `detail` en ASCII (sin tildes, comillas escapadas), porque
  RFC 6750 no admite otros caracteres en esa cabecera; el texto para mostrar es `detail`.
- Salvo los de la [clave](#clave-del-certificado), los demás 403 (certificado ajeno, desactivado, vencido, revocado…) no llevan `code` ni
  `WWW-Authenticate`: iniciar sesión otra vez no los resuelve.

Qué debe hacer el sistema (p. ej. el SGD) ante `mfa_required` o `reauth_required`:

1. Redirigir al usuario al login de Zitadel (authorization request OIDC) con `prompt=login` y
   `max_age=<max_age del desafío>`, para que se autentique de nuevo en lugar de reutilizar la
   sesión SSO.
2. El segundo factor lo impone la **política de login de Zitadel** (organización o proyecto con
   MFA obligatorio); el sistema no lo pide por su cuenta. Con `mfa_required` conviene avisar al
   usuario de que debe configurar un segundo factor si aún no lo tiene.
3. Con el token nuevo, repetir `POST /api/sign` con el mismo `certificate_id` y el nuevo
   `X-Signer-Token`. Si vuelve el mismo `code`, mostrar el `detail` y no reintentar en bucle.

Las firmas con DNIe (sesiones de firma) y con `pfx_url` no usan esta comprobación.

Los sistemas sin Zitadel no pueden usar certificados del servidor.

## Comprobantes de firmas hechas con el agente (2.x)

Para sistemas **sin Zitadel**: sus usuarios firman con el agente en su PC (certificados de la
máquina o DNIe) y el backend puede reportar el PDF firmado para que quede en la auditoría central.

```bash
curl -X POST https://api.firma.example.gob.pe/api/sign-receipts \
  -H "Authorization: Bearer tda_<KEY>" -H "Content-Type: application/json" \
  -d '{"content": "<PDF firmado en base64>", "user": {"id": "u7", "name": "Juan Pérez", "dni": "12345678"}}'
```

La API valida la **última firma** del PDF y responde 201:

```json
{
  "recorded": true, "valid": true, "trusted": true, "dni_matches": true,
  "signer": {"name": "PEREZ JUAN", "dni": "12345678", "subject": "…", "serial": "…"},
  "problems": []
}
```

`user` lo declara el sistema (la API no puede verificarlo): queda en la auditoría como
`signer.sub = "declarado:<id>"` con `action: "agent_receipt"`. `success` es `false` si la firma no
es válida, no es de confianza o el DNI del certificado no coincide con el declarado. Si el sistema
sí manda `X-Signer-Token`, se usa el usuario verificado de Zitadel. Un PDF sin firmas responde 422.

## Firma con DNIe (sesiones, 2.x)

Para usuarios de Zitadel que firman con su **DNIe**. El documento lo prepara la API, el agente en
la PC del usuario lo firma y la API **verifica el resultado** antes de aceptarlo. Necesita Redis
(`redis.url` / `REDIS_URL`; sin él estos endpoints responden 503).

1. El backend del sistema crea la sesión con su API key y el token del usuario:

   ```bash
   curl -X POST https://api.firma.example.gob.pe/api/sign-sessions \
     -H "Authorization: Bearer tda_<KEY>" -H "X-Signer-Token: <jwt del usuario>" \
     -H "Content-Type: application/json" \
     -d '{"url": "https://mi-servidor/oficio.pdf", "filename": "oficio.pdf", "profile_id": "<uuid>"}'
   ```

   Acepta los mismos campos de documento que `/api/sign` (sin `pfx_*` ni `certificate_id`;
   `stamp_style` inválido → 422). El
   usuario debe tener DNI en Zitadel (si no, 403). **201:**

   ```json
   {
     "session_id": "6f1c…", "status": "pending", "filename": "oficio.pdf",
     "expected_signatures": 1,
     "signer": {"sub": "…", "name": "Juan Pérez", "email": "…", "dni": "12345678"},
     "error": null, "created_at": "…", "expires_at": "…", "ticket": "tds_…"
   }
   ```

   El `ticket` se devuelve solo aquí; vale hasta `expires_at` (`redis.session_ttl_secs`, 600 s).

2. El navegador pasa `session_id`, `ticket` y la URL de la API al agente (comando WebSocket
   `sign_session`). El agente solo acepta APIs de su `trusted_apis`, descarga el documento
   (`GET /api/sign-sessions/{id}/document`, con el ticket), **rechaza el certificado si su DNI no es
   el del usuario** y devuelve el PDF firmado (`POST /api/sign-sessions/{id}/complete`,
   `{"content": "<base64>"}`).

3. La API acepta el PDF solo si: el original quedó intacto (actualización incremental), trae
   exactamente `expected_signatures` firmas nuevas, cada una es válida y de una entidad de
   confianza, y el DNI de cada certificado es el del usuario. Si no, la sesión queda `failed` (403
   con el motivo). El ticket deja de valer tras el primer `complete`.

4. El backend consulta `GET /api/sign-sessions/{id}` (estado) y descarga
   `GET /api/sign-sessions/{id}/result` (PDF, mismas cabeceras que `/api/sign`) con su API key.
   Otra key recibe 404. El resultado se guarda 10 minutos.

Cada sesión completada (o rechazada) queda en la auditoría con `action: "sign_session"`.

### Membrete y varias posiciones (protocolo 2)

`POST /api/sign-sessions` acepta además:

| Campo | Tipo | Descripción |
| --- | --- | --- |
| `kind` | string | `document` (por defecto) o `membrete`. Con `membrete` se requieren `lugar_y_fecha` y `nombre_doc` (como en `/api/sign-membrete`); la sesión espera **1** firma, en la página 1. |
| `placements` | object[] | Varias posiciones del sello (hasta 10), cada una `{"page_mode"?, "pages", "stamp_x", "stamp_y"}` (`page_mode` vacío = `list`). El agente las firma una tras otra sobre su propio resultado y entrega el PDF una vez; la sesión espera la suma de las páginas de todas. Solo con `kind: document`. |

Datos inválidos (otro `kind`, membrete sin textos o con `placements`, posición fuera del documento,
`page_mode` desconocido, `stamp_x`/`stamp_y` fuera de 0–1) → 422. Si el tipo del documento
(`doc_type_code`) tiene el sello **bloqueado**, `placements` se descarta y manda la posición del tipo.

Estas sesiones son de **protocolo 2**: el agente debe enviar `X-Tramitedoc-Session-Protocol: 2` en
`GET /api/sign-sessions/{id}/document`. Sin esa cabecera (agentes anteriores) responde **409**
`… actualiza el agente y vuelve a firmar`, porque un agente viejo firmaría un sello simple y la
verificación no lo notaría. En protocolo 2, `options` trae `kind: "membrete"`, `lugar_y_fecha` y
`nombre_doc`, o `placements`; las sesiones simples no cambian (sin claves nuevas).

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
