# Changelog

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
