# Changelog

## Unreleased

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
