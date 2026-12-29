# Changelog

## Unreleased

- **Motor de firma de tramitedoc-agent 2.0.0-beta.6**: un PDF con un `ByteRange` malicioso se informa como firma no
  válida (antes cortaba el pedido), firmar muchas páginas lee el PDF una sola vez, y hay topes para las descargas
  (200 MB) y los logos (25 megapíxeles). La API REST y gRPC no cambia.
- **El SGD gestiona los certificados de prueba**: `GET|POST /api/sgd/test-certificates` y `PATCH|DELETE …/{id}` con la
  API key; son los mismos de la consola y siguen sin firmar documentos reales. **Actualiza la API antes que el SGD.**
- **El SGD gestiona el PDF de cada tipo y el logo**: `PUT|DELETE /api/sgd/templates/{code}/pdf` y `GET|PUT|DELETE /api/sgd/logos`
  (logo y «| Firma Digital») con la API key; la consola ve y cambia lo mismo.
- **PDF del tipo para el SGD**: `GET /api/sgd/templates/{code}/pdf` devuelve el PDF sin firmar con los logos y el rótulo
  de los sellos, para colocarlos a escala desde el SGD. **Actualiza la API antes que el SGD.**
- **Las pruebas de un tipo de documento firman donde dice Sellos**: `test-sign` con `doc_type_code` y
  `POST /api/sgd/templates/{code}/preview` usan la posición del tipo (`doc_type_stamps`) y ya no un perfil de firma.
  `PUT …/document-types/{code}/guide` solo elige el sello; con `profile_id` → 422. Los perfiles siguen en la API
  para los sistemas que envían `profile_id`. **Actualiza la consola a la vez.**
- **Clave por certificado** (esquema `0018`): `certificate_key` al subir, generar o editar un certificado del servidor.
  Se guarda solo su hash Argon2id y cada firma la pide (`code` `certificate_key_required` / `_invalid` / `_locked`;
  5 fallos lo bloquean 15 minutos). Obligatoria al generar los de prueba. Los certificados sin clave no cambian.
  **Actualiza la consola y el SGD a la vez.**
- **Auditoría completa** (esquema `0017`): además de las firmas, registra cada cambio hecho desde la consola, el SGD o
  gRPC, las firmas rechazadas antes de empezar, las sesiones DNIe creadas y las firmas de prueba, con quién, sobre qué,
  desde qué IP y cómo terminó. `GET /api/admin/audit?kind=all` los devuelve, con filtros (`tenant_id`, `action`,
  `success`, `q`) y `total`; sin `kind` responde como antes.
- **Generar certificados de prueba**: `POST /api/admin/tenants/{ref}/test-certificates` `{"dni", "certificate_key"}` crea uno (EC P-256,
  un año) para un usuario del SGD, a nombre de «PRUEBA <nombre>» y de una CA en la que nadie confía. Solo sirve para
  las pruebas de la consola. Con `replace: true` reemplaza al generado antes.
- **Usuarios del SGD** (esquema `0016`, tabla `tenant_users`): cada SGD envía con su API key la lista de sus usuarios
  activos, solo DNI y nombre (`PUT /api/sgd/users`, reemplaza la anterior). La consola la lee en
  `GET /api/admin/tenants/{ref}/users` y los certificados traen `holder_name`, el usuario con ese DNI.
- **Un solo logo por entidad**: `PUT`/`DELETE /api/admin/tenants/{ref}/logos` lo guarda (sin su margen transparente) o
  lo quita para los cinco tipos de sello. Las rutas por tipo siguen igual.
- **«| Firma Digital» junto al logo** (`logo_label` de la entidad, esquema `0015`): lo dibuja el motor de
  tramitedoc-agent en los sellos `firma`; también viaja en las sesiones. Requiere la versión del agente que lo trae.
- **Posición de la firma en los perfiles «SGD · …»**: pasa a la posición por defecto (arriba a la derecha), la que
  marcan las guías. El esquema `0014` corrige los perfiles que conservan la posición original; los movidos a mano
  no cambian.
- **PDF de prueba generado desde la plantilla**: subir uno por tipo es opcional (`PUT …/templates/{code}/pdf`,
  p. ej. la plantilla con las guías dibujadas) y, si está, se usa en su lugar. `test-sign` acepta
  `doc_type_code` y `POST /api/sgd/templates/{code}/preview` firma el PDF convertido del DOCX; se guarda
  hasta que cambie la plantilla. Rutas nuevas: `GET …/templates/{code}/pdf` y
  `PUT …/document-types/{code}/guide`.
  - Servicio nuevo `tramitedoc-converter` (`docker/converter`: Gotenberg con LibreOffice y la fuente
    equivalente a Arial Narrow) y `APP__CONVERTER__URL`. Es interno: no tiene autenticación, no lo publiques.
    Sin él, las pruebas de las plantillas responden 503 y el resto funciona igual.
  - La guía pasa del PDF de prueba al tipo (esquema `0013`, tabla `doc_type_guides`): la migración copia
    las existentes y no borra ningún PDF. `document-types` deja de traer `sample`.
  - `has_sample` (`GET /api/sgd/templates`) ahora dice si hay un PDF subido o conversor. **Actualiza la consola a la vez.**

- **CORS**: se permite `PUT`. Sin él, la consola web no podía subir logos ni plantillas ni guardar
  la posición de los sellos («No se pudo contactar la API»).

- **El SGD actualiza plantillas** después de la importación inicial: `PUT /api/sgd/templates/{code}`
  con `base_sha256` (el de la plantilla que descargó) reemplaza la de tramitedoc solo si sigue siendo
  esa versión (200, `source: sgd`); si cambió o no hay plantilla → 409 `La plantilla cambió en
  tramitedoc…`; `base_sha256` mal formado → 422. Comparación y reemplazo en una sola sentencia.
  Sin `base_sha256` sigue siendo la importación inicial (201/409); el texto de ese 409 ahora explica
  cómo reemplazarla.

- **Sesiones con membrete y con varias posiciones** (protocolo 2 de sesiones):
  `POST /api/sign-sessions` acepta `kind: "membrete"` (con `lugar_y_fecha` y `nombre_doc`; 1 firma)
  y `placements` (hasta 10 posiciones firmadas una tras otra; se espera la suma de sus páginas). Un
  sello del tipo bloqueado descarta `placements`. `GET /api/sign-sessions/{id}/document` entrega esas
  sesiones solo a agentes que envían `X-Tramitedoc-Session-Protocol: 2` (si no, 409); las sesiones
  simples no cambian. Redis guarda los campos nuevos solo cuando se usan.

- **Posición de los sellos por tipo de documento** (esquema `0012`, tabla `doc_type_stamps`): por
  entidad, tipo del catálogo del SGD y estilo de sello, `page_mode`/`pages` y `stamp_x`/`stamp_y`
  fijos, con `locked` y `version`.
  - `POST /api/sign` y `POST /api/sign-sessions` aceptan `doc_type_code`: sin bloqueo completan la
    posición y las páginas que la petición no trae; con `locked` mandan sobre la petición. Se aplica
    antes del perfil. Código inválido o key sin entidad → 422.
  - Edición desde el SGD (`GET /api/sgd/stamps`, `PUT|DELETE /api/sgd/document-types/{code}/stamps/{style}`)
    y la consola (`GET /api/admin/tenants/{ref}/stamps`,
    `PUT|DELETE /api/admin/tenants/{ref}/document-types/{code}/stamps/{style}`); un `PUT` con una
    `version` vieja → 409.
  - Interno: los tipos de perfiles de firma pasan a `api-domain/src/profiles.rs`.

- **Plantillas del SGD** (esquema `0011`, tablas `sgd_document_types` y `tenant_templates`, columna
  `tenant_samples.doc_type_code`): tramitedoc es la fuente de verdad de las plantillas DOCX de cada
  tipo de documento del SGD de la entidad.
  - Con la API key de sistema (mismas reglas que `/api/sgd/status`):
    `PUT /api/sgd/document-types` reemplaza el catálogo (≤ 500 tipos; `code` 1–20 caracteres,
    `name` ≤ 200, `template_sha256` del SGD) y responde las plantillas de tramitedoc de los códigos
    listados y `import` (los que el SGD tiene y tramitedoc no); `GET /api/sgd/templates` (con
    `guide` y `has_sample`), `GET /api/sgd/templates/{code}` (`docx_base64`),
    `PUT /api/sgd/templates/{code}` (importación inicial, `source: sgd`; 409 si tramitedoc ya tiene
    una) y `POST /api/sgd/templates/{code}/preview` (firma de prueba del PDF de prueba del tipo con
    su guía, mismo motor y respuesta que `test-sign-pdf`).
  - Consola (admin): `GET /api/admin/tenants/{ref}/document-types` (catálogo con plantilla,
    `in_sync`, PDF de prueba y guía de cada tipo, más `orphans` y `catalog_updated_at`) y
    `PUT|GET|DELETE /api/admin/tenants/{ref}/templates/{code}` (`source: console`).
  - DOCX validado sin dependencias nuevas: ZIP ≤ 10 MB con `word/document.xml` en el directorio
    central (422 con mensaje en español).
  - Los PDF de prueba (`/samples`) aceptan `doc_type_code`: debe estar en el catálogo (422), uno por
    tipo y entidad (409 `Ese tipo ya tiene un PDF de prueba`); `PATCH` con `null` lo desvincula.

- **Sincronización con el SGD** (esquema `0010`, tabla `sgd_status`): el SGD de cada entidad (interno)
  empuja a tramitedoc con su API key de sistema (key sin entidad → 403 `La credencial no pertenece
  a una entidad`; entidad desactivada → 403):
  - `PUT /api/sgd/status` (`version`, `app_url` http(s) o vacía, `checks` objeto ≤ 16 KB): guarda el
    último estado del sistema con la IP del llamador y responde entidad, key, logos efectivos
    (`source: system|tenant`), conteo de certificados reales (`total`, `active`, `expiring_30d`) y
    `server_time`.
  - `GET|POST /api/sgd/certificates`, `PATCH|DELETE /api/sgd/certificates/{id}`: los certificados
    reales de su entidad, con la misma validación y cifrado que la subida del administrador (entidad
    forzada, nunca de prueba); los de otra entidad o de prueba → 404.
  - `GET /api/admin/tenants/{ref}/sgd-status` (admin): lo que reportó cada sistema de la entidad.

- **Módulo «Firmar» de la consola**:
  - `POST /api/admin/test-sign-pdf`: firma en el servidor un PDF subido (≤ 20 MB) con un certificado
    de prueba (el indicado o el más reciente de la entidad `tenant`, o el incluido), sin auditoría,
    para ver la posición del sello; acepta perfil o `stamp_style`, `stamp_x`/`stamp_y`, `page_mode`,
    `pages`, `motivo`, `cargo`, `lugar` y un logo PNG de un solo uso (`logo_png_base64` > entidad >
    servidor). Responde `ok`, el PDF firmado, `certificate`, `logo_source` y la validación.
  - `POST /api/admin/validate-pdf`: valida un PDF subido con la misma respuesta que `/api/validate`.
  - `test-sign` comparte el motor: `TestInput` admite logo de un solo uso, entidad en vez de sistema
    y los campos de posición/páginas/motivo.
- **Recursos por entidad** (esquema `0009`):
  - **Logos de la entidad** (`/api/admin/tenants/{ref}/logos*`, tabla `tenant_logos`): mismos tipos y
    validación que los del sistema. Al firmar y en `GET /api/logos/{kind}`, un sistema sin logo
    propio de ese tipo usa el de su entidad (petición/perfil > sistema > entidad > servidor).
    `GET /api/admin/keys/{id}/logos` agrega `tenant_logos` (los heredados).
  - **Plantillas de prueba** (`/api/admin/tenants/{ref}/samples*`, tabla `tenant_samples`): PDF de
    la entidad (≤ 10 MB) con su guía (`profile_id` global o de un sistema de la entidad, o
    `stamp_style`).
  - **Certificados de prueba** (`is_test` en `server_certificates` y en `/api/admin/certificates*`,
    filtro `?is_test=`): requieren entidad, no exigen cadena de confianza y nunca firman documentos
    reales (fuera de `GET /api/certificates`; `/api/sign` con su `certificate_id` → 403).
  - **`test-sign`** acepta `sample_id` (en vez de `template`) y `certificate_id`; sin perfil en el
    body aplica el de la plantilla; firma con el certificado de prueba más reciente de la entidad o,
    si no tiene, con el incluido. La respuesta agrega `sample_id` y `certificate`
    (`{id, subject, source: builtin|tenant}`). `GET /api/admin/test-templates?tenant=` agrega las
    plantillas de la entidad (`source: tenant`) y `tenant_certificates`.
- **Entidades con su propio Zitadel** (`/api/admin/tenants*`, esquema `0008`): cada entidad registra
  `issuer`, `audiences` y `dni_claim`; sus API keys y certificados del servidor le pertenecen
  (`tenant_id`). El `X-Signer-Token` se valida solo con el Zitadel de la entidad de la key (JWKS en
  caché por issuer) y cada usuario solo ve y usa los certificados de su entidad. Entidad desactivada:
  sus sistemas no firman con usuario. Keys y certificados sin entidad siguen con `zitadel.issuer`.
  CLI `create-key --tenant`.
- **`GET /api/logos/{kind}`** (API key): cada sistema lee el PNG de **su propio** logo
  (`Content-Type: image/png`, `ETag` = sha256; 404 si no lo tiene), para los clientes que estampan
  del lado del usuario (Firma Perú, agente local). El SGD ya no guarda logos ni certificados.
- **Step-up al firmar con certificados del servidor** (RFC 9470): sin segundo factor o con login
  antiguo, `POST /api/sign` responde 403 con `code` (`mfa_required` / `reauth_required`) y
  `WWW-Authenticate: Bearer error="insufficient_user_authentication", …, max_age=<s>`.
- **Logos por sistema y estilo de sello** (`/api/admin/keys/{id}/logos*`): cada API key guarda un PNG
  por tipo (`firma`, `visto_bueno`, `solo_logo`, `recibido`, `membrete`; ≤ 512 KB, ≤ 2000 px), que se
  aplica al firmar cuando ni la petición ni el perfil traen `logo_url` (también en `test-sign` y en
  las sesiones DNIe, como `logo_png_base64`). `stamp_style` en perfiles, `/api/sign`, sesiones y
  `test-sign`; `visto_bueno` se mantiene sincronizado. Tabla `system_logos` (esquema `0007`).
- **Variables `APP__SECCION__CLAVE`** (p. ej. `APP__SERVER__PORT`), iguales en API, agente y consola;
  `APP_ENV`/`APP_CONFIG_DIR`. `TRAMITEDOC__*`, `TRAMITEDOC_ENV`/`TRAMITEDOC_CONFIG_DIR` y los nombres de
  la 1.x se siguen aceptando. `.env.example` agrupado por sección.
- **Usuario firmante con Zitadel** (`X-Signer-Token`): la API valida el token del usuario y lo
  registra en la auditoría (sub, nombre, correo, DNI desde los metadatos, segundo factor). Keys con
  `require_signer` rechazan firmas anónimas (`--require-signer` en `create-key`). Configuración:
  `zitadel.signer_audiences`, `zitadel.dni_claim`.
- **Firma con DNIe por sesiones** (`/api/sign-sessions*`): la API prepara el documento, el agente
  lo firma en la PC del usuario (comando `sign_session`, `trusted_apis`) y la API verifica original
  intacto, firmas válidas y de confianza y **DNI del certificado = DNI del usuario**. Nuevo
  adaptador `api-redis` (`redis.url`/`REDIS_URL`); Redis en `compose.yml` y `make setup`/`make dev`.
- **Certificados en el servidor** (`/api/admin/certificates*`, `GET /api/certificates`): `.pfx`
  cifrado con AES-256-GCM (`CERT_MASTER_KEY`, adaptador `api-vault`), vigencia, confianza y
  revocación comprobadas al subir y al firmar. Solo los usa el usuario de Zitadel dueño (mismo DNI
  o `allowed_subjects`) con segundo factor reciente (`certificates.max_auth_age_secs`), vía
  `certificate_id` en `/api/sign`. Tabla `server_certificates` (esquema `0005`).
- **Comprobantes** (`POST /api/sign-receipts`): los sistemas sin Zitadel reportan el PDF firmado
  con el agente; la API valida la última firma, compara el DNI declarado y lo audita como
  `agent_receipt` (usuario `declarado:<id>`).
- **Auditoría** con firmante, certificado, IP y sesión (esquema `0004`); el JSON de la 1.x no cambia.

- **Perfiles de firma** (modelo "agente automatizado" de Firma Perú): una API key por sistema y
  parámetros de firma administrables (`signature_level` B/T/LT, TSA, motivo, cargo, lugar,
  páginas, posición, visto bueno, logo), globales o por key. `GET/POST /api/admin/profiles` y
  `GET/PATCH/DELETE /api/admin/profiles/{profile_id}`; `POST /api/sign` y `/api/sign-membrete`
  aceptan `profile_id` (la petición siempre manda). Nueva tabla `signing_profiles` (esquema `0003`).
  `LTA`, XAdES/CAdES y los estilos de sello de Firma Perú no están soportados.
- **CORS** configurable para la consola web (`server.cors_origins`,
  `TRAMITEDOC__SERVER__CORS_ORIGINS`); vacío por defecto.
- La "Ubicación" de las firmas dice `Firma <versión>` en lugar de `Firma GRA <versión>` (motor de `tramitedoc-agent`).
- gRPC sigue sin perfiles (los protos `tramitedoc.v1` no tienen el campo).

## 2.0.0-beta.1

Primer release como repositorio propio. Hasta ahora el servidor vivía en `tramitedoc-agent`
(`services/tramitedoc-api`); el historial anterior está en ese repositorio.

- Arquitectura hexagonal propia (`api-domain`, `api-application`, adaptadores `api-http`,
  `api-grpc`, `api-postgres`, `api-zitadel`); el motor de firma llega de `tramitedoc-agent` como
  dependencia git fijada.
- Configuración por capas (`config/*.toml` y variables `TRAMITEDOC__SECCION__CLAVE`), compatible
  con todas las variables de la 1.x.
- Logs JSON estructurados con `x-request-id` y latencia por petición.
- Misma API REST, gRPC, CLI y base de datos que la versión servida desde `tramitedoc-agent`.
