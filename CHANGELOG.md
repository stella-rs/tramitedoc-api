# Changelog

## Unreleased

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
