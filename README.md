# mcpservertools

MCP server para explorar PostgreSQL de forma dinamica y ejecutar consultas de solo lectura de manera segura.

## Caracteristicas

- Conexion dinamica en runtime sin depender de `env` en `opencode.json`.
- Listado de bases de datos disponibles.
- Seleccion de base activa para consultas subsecuentes.
- Ejecucion de `SELECT` con validacion de seguridad (solo lectura).
- Exploracion de esquemas y tablas:
  - listar tablas
  - buscar tablas por patron
  - describir estructura de tabla
  - obtener muestra de registros
- Enmascarado automatico de campos sensibles (`password`, `contrasena`, `token`, etc.).

## Requisitos

- Python 3.13+
- PostgreSQL accesible
- Dependencias:
  - `fastmcp`
  - `psycopg2`
  - `cryptography`
- Si `psycopg2` se compila desde su sdist en Linux, se necesita un compilador C, los headers de desarrollo del Python usado, los headers de desarrollo de libpq y `pg_config` disponible en `PATH`.
- Ejemplo Debian/Ubuntu para el Python empaquetado por la distribución: `sudo apt install build-essential python3-dev libpq-dev`. Los nombres y versiones de los paquetes varían según la distribución y la versión de Python; instala headers que correspondan al intérprete utilizado.

## Instalacion

```bash
uv sync
```

`build.sh` construye el wheel y lo instala solo en `.venv`; ejecuta primero `uv sync`.

## Ejecucion

```bash
mcp-postgres-toolkit
```

El entry point usa exclusivamente transporte `stdio`; las conexiones HTTP/SSE no están habilitadas.

## Configuracion de conexion (runtime)

Primero configura la conexion desde el cliente MCP:

- `set_connection_config(host, user, password, port="5432", default_database=None)`

Despues puedes consultar:

1. `list_databases()`
2. `connect_database("mb_compras")`
3. `list_tables()`
4. `describe_table("Usuarios")`
5. `sample_table("Usuarios", limit=10)`
6. `run_query('SELECT * FROM "Usuarios" LIMIT 20')`

## Tools disponibles

- `set_connection_config`
- `get_connection_config_status`
- `save_connection`
- `list_connections`
- `use_connection`
- `remove_connection`
- `list_databases`
- `get_active_database`
- `connect_database`
- `list_schemas`
- `list_tables`
- `search_tables`
- `describe_table`
- `describe_foreign_keys`
- `sample_table`
- `run_query`
- `run_query_safe`
- `explain_query`
- `count_rows`

## Seguridad

- `run_query` permite `SELECT` y `WITH` de solo lectura.
- Cada conexion usa transacciones PostgreSQL de solo lectura; la validacion SQL es un rechazo temprano, no una frontera de seguridad.
- El transporte `stdio` mantiene la configuración activa dentro del proceso del cliente; no se ofrece un modo HTTP multiusuario.
- Configura el rol PostgreSQL con privilegios minimos de lectura sobre los objetos necesarios. El toolkit no aprovisiona ni modifica permisos.
- Se bloquean multiples sentencias en una sola consulta.
- El enmascarado (`***`) es de mejor esfuerzo: también reconoce aliases de referencias directas cuando psycopg2 informa la tabla y columna de origen. `masked_sensitive_fields` no garantiza que no queden secretos; expresiones, funciones o metadatos ausentes pueden impedir la detección.
- La protección real de secretos requiere permisos por columna o vistas diseñadas para ocultarlos, accesibles con un rol de mínimo privilegio.
- Las conexiones persistentes guardan la contrasena cifrada con `MCP_MASTER_KEY`.

## Notas

- `run_query` y `run_query_safe` aceptan `timeout_ms` (15 s por defecto, limitado a 1–120 s) y devuelven como máximo 200 filas. `row_count` cuenta solo las filas devueltas y `rows_limited` indica si había más; no se calcula el total completo.
- Todas las operaciones usan un timeout PostgreSQL predeterminado de 15 s; `run_query`, `run_query_safe`, `explain_query` y `count_rows` permiten ajustarlo mediante `timeout_ms`.
- La configuracion de conexion en runtime vive mientras el proceso MCP este encendido.
- Si reinicias el servidor, vuelve a ejecutar `set_connection_config`.
- Si usas `save_connection`, define `MCP_MASTER_KEY` en el entorno del servidor.
