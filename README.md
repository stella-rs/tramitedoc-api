<p align="center"><img src="docs/logo.png" alt="Tramitedoc" width="96"></p>

# tramitedoc-api

Servidor de firma digital PAdES del Gobierno Regional de Ayacucho: **API REST y gRPC en el mismo
puerto**, API keys por sistema, dominios permitidos y auditoría en PostgreSQL. Firma con `.pfx` en
memoria, sin instalar nada en el equipo del usuario, y coordina la firma con **DNIe** de usuarios de
Zitadel (sesiones en Redis, firmadas por el agente y verificadas aquí; ver
[`docs/api-rest.md`](docs/api-rest.md#firma-con-dnie-sesiones-2x)).

Es uno de los tres proyectos de Tramitedoc:

| Proyecto | Dónde corre | Qué hace |
| --- | --- | --- |
| [`tramitedoc-agent`](../tramitedoc-agent) | En cada PC | Firma con DNIe, almacén del SO o `.pfx` para los sistemas web (WebSocket). Contiene el **motor de firma** (`td-*`) que usa este servidor. |
| **`tramitedoc-api`** (este repo) | Servidor | Firma en servidor, API keys, dominios, auditoría y administración. |
| [`tramitedoc-gui`](../tramitedoc-gui) | Web, equipo de desarrollo | Consola de administración sobre esta API. |

La API REST y la base de datos son las mismas de la 1.x: las keys existentes siguen valiendo y los
clientes no cambian (contrato en [`contracts/rest/`](contracts/rest)).

## Documentación

| Documento | Contenido |
| --- | --- |
| [`docs/api-rest.md`](docs/api-rest.md) | Endpoints, autenticación, configuración, perfiles de firma (Firma Perú), CORS, errores y auditoría. |
| [`config/default.toml`](config/default.toml) | Todas las claves de configuración con su valor por defecto. |
| [`contracts/rest/`](contracts/rest) | Sesión REST congelada de la 1.x (64 pasos) y diferencias intencionales. |
| [`docs/bruno/tramitedoc-api`](docs/bruno/tramitedoc-api) | Colección de requests (Bruno). |

## Uso

```bash
make help        # todos los objetivos
make setup       # .env (si falta) + PostgreSQL y Redis (Docker) + migraciones, una sola vez
make dev         # servidor en :8000 (levanta PostgreSQL y Redis si están detenidos)
make check       # formato, clippy y pruebas, como la CI
make docker      # imagen (lee tramitedoc-agent con GITHUB_TOKEN o gh auth)
```

CLI, igual que la 1.x: `tramitedoc-api [serve | migrate | create-key --name NOMBRE
[--check-domains] [--require-signer] [--expires-at ISO8601] [--tenant SLUG] | list-keys | --version]`.

**Multi-entidad**: cada entidad registra su propio Zitadel (`/api/admin/tenants`); sus sistemas y
certificados le pertenecen y solo aceptan tokens de ese Zitadel
([`docs/api-rest.md`](docs/api-rest.md#entidades-2x)).

### Configuración

Por capas, como viper (`config-rs`): valores por defecto < `config/default.toml` <
`config/{APP_ENV}.toml` < `config/local.toml` < variables de la 1.x (`DATABASE_URL`,
`ZITADEL_*`, `TSL_URL`…) < `TRAMITEDOC__…` (2.0 beta) < `APP__SECCION__CLAVE`. Plantilla agrupada:
[`.env.example`](.env.example). Detalle en
[`docs/api-rest.md`](docs/api-rest.md#configuración).

### Conversor de plantillas

Para probar la firma de las plantillas DOCX se convierten a PDF con [`docker/converter`](docker/converter/Dockerfile)
(Gotenberg con LibreOffice). En desarrollo lo levanta `make db/up` en `localhost:3010`; en producción,
despliega esa imagen en la misma red privada y define `APP__CONVERTER__URL`. No tiene autenticación: no
la publiques. Sin conversor solo dejan de funcionar esas pruebas.

### Logs

`tracing` con salida JSON, un objeto por línea al estilo zerolog, o `pretty` para desarrollo
(`APP__LOG__FORMAT=pretty`). Cada petición lleva `x-request-id` y un span con método, ruta,
estado y latencia.

## Arquitectura

Hexagonal: el dominio y los casos de uso no hacen E/S; los adaptadores implementan sus puertos y no
dependen entre sí. La CI lo verifica (job *Hexagonal architecture*).

```
crates/
├── api-domain/         modelos y PUERTOS del servidor (keys, dominios, auditoría, admins, perfiles). Sin E/S.
├── api-application/    casos de uso: autenticar keys, firmar/validar con auditoría, administrar keys y perfiles
└── adapters/
    ├── api-http/       entrada: REST (axum), compatible con la de FastAPI de la 1.x
    ├── api-grpc/       entrada: gRPC (tonic) en el mismo puerto
    ├── api-gotenberg/  salida: plantillas DOCX → PDF (Gotenberg)
    ├── api-testca/     salida: certificados de prueba generados (.pfx)
    ├── api-postgres/   salida: PostgreSQL (sqlx), esquema de la 1.x
    └── api-zitadel/    salida: JWT de administradores (Zitadel)
services/
└── tramitedoc-api/     binario: configuración, logs, CLI y raíz de composición
```

El **motor de firma** (`td-domain`, `td-application`, `td-pades`, `td-x509`, `td-pkcs12`, `td-net`,
`td-os`, `td-proto`, `td-grpc`, `td-legacy-json`) viene de `tramitedoc-agent` como dependencia git
fijada a un commit. Para actualizarlo: `make agent/rev REV=<sha>`. El repositorio es público: ni
Cargo, ni la CI, ni `docker build` necesitan token.

## Pruebas

El material de prueba está en [`test/`](test/README.md). Todo se corre con `make`:

| Comando | Qué hace |
| --- | --- |
| `make test` | Todas las pruebas del workspace, como la CI |
| `make test PKG=api-http` | Las de un crate |
| `make test T=tenant` | Solo las que contienen `tenant` en el nombre |
| `make test-db/docker` | PostgreSQL real en un contenedor desechable (como la CI) |
| `TD_TEST_DATABASE_URL=postgres://… make test-db` | PostgreSQL real en una base propia (se borra) |
| `TD_TEST_REDIS_URL=redis://… make test-redis` | Redis real |
| `TD_TEST_CONVERTER_URL=http://localhost:3010 make test-converter` | Conversor DOCX → PDF real |
| `make check` | Formato, clippy y pruebas |

- **Contrato REST**: `contracts/rest/session.json`, 64 pasos capturados de la 1.x.
- **Perfiles de firma y CORS** (`tests/profiles_rest.rs`): CRUD de administración, firma con
  `profile_id` y preflight de la consola web.
- **gRPC de punta a punta**, sobre el mismo puerto que REST.
- **Zitadel**: JWT firmados con la PKI de prueba de `test/pki/`.

## Publicación

Tags `v2.*` → `release.yml` publica `ghcr.io/<owner>/tramitedoc-api:<versión>` y `:beta` o
`:latest`. La versión del tag tiene que coincidir con la del workspace.
