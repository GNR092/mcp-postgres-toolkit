import os
import re
import json
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Optional

import psycopg2
from fastmcp import FastMCP
from psycopg2.extras import RealDictCursor
from psycopg2 import sql
from cryptography.fernet import Fernet, InvalidToken

app = FastMCP("mcp-postgres-toolkit")
ACTIVE_DATABASE: Optional[str] = None
MAX_DEFAULT_ROWS = 200
RUNTIME_CONN_CONFIG: Dict[str, str] = {}
SENSITIVE_COLUMN_PATTERNS = [
    r"password",
    r"contrasena",
    r"token",
    r"secret",
    r"api[_-]?key",
    r"firma",
]
DANGEROUS_SQL_KEYWORDS = {
    "drop",
    "alter",
    "truncate",
    "insert",
    "update",
    "delete",
    "grant",
    "revoke",
    "create",
    "comment",
}
CONNECTIONS_FILE = Path.home() / ".config" / "mcp-postgres-toolkit" / "connections.json"


def _env(*keys: str, default: Optional[str] = None) -> Optional[str]:
    """Retorna el primer valor de entorno no vacio encontrado."""
    for key in keys:
        value = os.environ.get(key)
        if value:
            return value
    return default


def _cfg(primary_key: str, *env_keys: str, default: Optional[str] = None) -> Optional[str]:
    """Retorna valor de configuracion en runtime o variables de entorno."""
    runtime_value = RUNTIME_CONN_CONFIG.get(primary_key)
    if runtime_value:
        return runtime_value
    return _env(*env_keys, default=default)


def _reset_connection_database(default_database: Optional[str]) -> None:
    """Resuelve la base para una nueva conexion sin conservar el perfil previo."""
    global ACTIVE_DATABASE

    RUNTIME_CONN_CONFIG.pop("default_database", None)
    if default_database:
        RUNTIME_CONN_CONFIG["default_database"] = default_database
    ACTIVE_DATABASE = default_database or _env("DB_NAME", "PGDATABASE")


def _ensure_connections_dir() -> None:
    """Crea el directorio de configuracion local si no existe."""
    CONNECTIONS_FILE.parent.mkdir(parents=True, exist_ok=True)


@contextmanager
def _connections_store_lock():
    """Serializa las operaciones de escritura del almacen entre procesos."""
    _ensure_connections_dir()
    lock_path = CONNECTIONS_FILE.with_name(CONNECTIONS_FILE.name + ".lock")
    with lock_path.open("a+b") as lock_file:
        if os.name == "nt":
            import msvcrt

            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _get_fernet() -> Fernet:
    """Construye el cifrador a partir de MCP_MASTER_KEY."""
    key = _env("MCP_MASTER_KEY")
    if not key:
        raise ValueError("Falta MCP_MASTER_KEY para guardar o usar conexiones persistentes.")
    try:
        return Fernet(key.encode("utf-8"))
    except Exception as exc:
        raise ValueError("MCP_MASTER_KEY no es valido para Fernet.") from exc


def _read_connections_store() -> Dict[str, Any]:
    """Carga el almacén de conexiones cifradas desde disco."""
    if not CONNECTIONS_FILE.exists():
        return {"connections": {}}

    with CONNECTIONS_FILE.open("r", encoding="utf-8") as fp:
        data = json.load(fp)
    if "connections" not in data or not isinstance(data["connections"], dict):
        return {"connections": {}}
    return data


def _write_connections_store(data: Dict[str, Any]) -> None:
    """Persiste el almacén de conexiones en disco."""
    _ensure_connections_dir()
    fd, temp_path = tempfile.mkstemp(
        dir=CONNECTIONS_FILE.parent,
        prefix=f".{CONNECTIONS_FILE.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            json.dump(data, fp, ensure_ascii=True, indent=2)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(temp_path, CONNECTIONS_FILE)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def _decrypt_connection_payload(encrypted_password: str) -> str:
    """Descifra una contrasena previamente almacenada."""
    fernet = _get_fernet()
    try:
        return fernet.decrypt(encrypted_password.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("No se pudo descifrar la contrasena: revisa MCP_MASTER_KEY.") from exc


def _is_sensitive_column(column_name: str) -> bool:
    """Indica si el nombre de columna coincide con un patron sensible."""
    normalized = column_name.strip().lower()
    return any(re.search(pattern, normalized) for pattern in SENSITIVE_COLUMN_PATTERNS)


def _sensitive_source_aliases(conn, description) -> set[str]:
    """Resuelve en lote los alias cuya columna de origen es sensible."""
    sources: dict[tuple[int, int], set[str]] = {}
    for column in description or ():
        name = getattr(column, "name", None)
        if name is None:
            try:
                name = column[0]
            except (IndexError, TypeError):
                continue

        table_oid = getattr(column, "table_oid", None)
        table_column = getattr(column, "table_column", None)
        if (
            not isinstance(name, str)
            or not isinstance(table_oid, int)
            or isinstance(table_oid, bool)
            or not 0 < table_oid <= 0xFFFFFFFF
            or not isinstance(table_column, int)
            or isinstance(table_column, bool)
            or table_column <= 0
            or not -32768 <= table_column <= 32767
        ):
            continue
        sources.setdefault((table_oid, table_column), set()).add(name)

    if not sources:
        return set()

    value_rows = ", ".join(
        "(%s::oid, %s::smallint)" for _ in sources
    )
    query = f"""
        SELECT attrelid, attnum, attname
        FROM pg_catalog.pg_attribute
        WHERE (attrelid, attnum) IN ({value_rows})
          AND NOT attisdropped
    """
    params = tuple(value for source in sources for value in source)
    with conn.cursor() as cur:
        cur.execute(query, params)
        sensitive_sources = {
            (row["attrelid"], row["attnum"])
            for row in cur.fetchall()
            if _is_sensitive_column(row["attname"])
        }

    # Duplicate output names share one dict key; mask it if any source is sensitive.
    return {
        name
        for source, names in sources.items()
        if source in sensitive_sources
        for name in names
    }


def _mask_sensitive_rows(
    rows: list[Dict[str, Any]],
    mask: str = "***",
    source_sensitive_columns: Optional[set[str]] = None,
) -> list[Dict[str, Any]]:
    """Enmascara campos sensibles en un conjunto de filas."""
    source_sensitive_columns = source_sensitive_columns or set()
    masked_rows: list[Dict[str, Any]] = []
    for row in rows:
        masked_row: Dict[str, Any] = {}
        for key, value in row.items():
            if (
                (_is_sensitive_column(key) or key in source_sensitive_columns)
                and value is not None
            ):
                masked_row[key] = mask
            else:
                masked_row[key] = value
        masked_rows.append(masked_row)
    return masked_rows


def _fetch_limited_rows(
    cur,
    limit: int = MAX_DEFAULT_ROWS,
) -> tuple[list[Dict[str, Any]], int, bool]:
    """Lee como máximo el límite y una fila para detectar truncamiento."""
    batch = cur.fetchmany(limit + 1)
    return batch[:limit], min(len(batch), limit), len(batch) > limit


def _sql_tokens(query: str) -> list[str]:
    tokens = []
    index = 0
    while index < len(query):
        if query[index].isspace():
            index += 1
        elif query.startswith("--", index):
            end = query.find("\n", index)
            index = len(query) if end < 0 else end + 1
        elif query.startswith("/*", index):
            index += 2
            depth = 1
            while index < len(query) and depth:
                if query.startswith("/*", index):
                    depth += 1
                    index += 2
                elif query.startswith("*/", index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
        elif query[index] in "'\"":
            quote = query[index]
            escape_string = (
                quote == "'"
                and index > 0
                and query[index - 1] in "eE"
                and (index < 2 or not (query[index - 2].isalnum() or query[index - 2] in "_$"))
            )
            index += 1
            while index < len(query):
                if escape_string and query[index] == "\\":
                    index += 2
                elif query[index] == quote:
                    if index + 1 < len(query) and query[index + 1] == quote:
                        index += 2
                    else:
                        index += 1
                        break
                else:
                    index += 1
        elif query[index] == "$" and (
            delimiter := re.match(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$", query[index:])
        ):
            marker = delimiter.group()
            end = query.find(marker, index + len(marker))
            index = len(query) if end < 0 else end + len(marker)
        elif query[index] == ";":
            tokens.append(";")
            index += 1
        elif word := re.match(r"[A-Za-z_][A-Za-z_0-9$]*", query[index:]):
            tokens.append(word.group().lower())
            index += len(word.group())
        else:
            index += 1
    return tokens


def _validate_single_statement(query: str) -> list[str]:
    """Valida que la consulta sea una sola sentencia SQL."""
    tokens = _sql_tokens(query)
    separators = [index for index, token in enumerate(tokens) if token == ";"]
    if len(separators) > 1 or (separators and separators[0] != len(tokens) - 1):
        raise ValueError("Solo se permite una sentencia SQL por consulta.")
    return tokens


def _validate_read_only_sql(query: str) -> None:
    """Valida el tipo de sentencia antes de ejecutar en una transacción de solo lectura."""
    tokens = _validate_single_statement(query)
    if not tokens or tokens[0] not in {"select", "with"}:
        raise ValueError("Solo se permiten consultas de lectura (SELECT/WITH).")

    if DANGEROUS_SQL_KEYWORDS.intersection(tokens):
        raise ValueError("La consulta contiene keywords bloqueadas por seguridad.")


def get_db_connection(database: Optional[str] = None):
    """
    Crea y retorna una conexion a PostgreSQL.

    Args:
        database: Nombre de base de datos a usar. Si no se envia, usa la base activa
            definida con `connect_database`; si no existe, usa `DB_NAME`.

    Returns:
        Conexion psycopg2 con cursor tipo diccionario.

    Raises:
        ValueError: Si no se pudo resolver el nombre de base de datos.
    """
    db_name = database or ACTIVE_DATABASE or _env("DB_NAME", "PGDATABASE")

    if not db_name:
        raise ValueError("No se encontro el nombre de base de datos. Define DB_NAME o envia 'database'.")

    conn = psycopg2.connect(
        host=_cfg("host", "DB_HOST", "PGHOST", default="localhost"),
        database=db_name,
        user=_cfg("user", "DB_USER", "PGUSER"),
        password=_cfg("password", "DB_PASS", "PGPASSWORD"),
        port=_cfg("port", "DB_PORT", "PGPORT", default="5432"),
        connect_timeout=5,
        options="-c statement_timeout=15000",
        cursor_factory=RealDictCursor,
    )
    try:
        conn.set_session(readonly=True)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        raise
    return conn


def _resolve_database(database: Optional[str] = None) -> str:
    """
    Resuelve que base de datos se debe usar en la operacion.

    Orden de prioridad: argumento `database`, base activa, variable `DB_NAME`.
    """
    db_name = (
        database
        or ACTIVE_DATABASE
        or RUNTIME_CONN_CONFIG.get("default_database")
        or _env("DB_NAME", "PGDATABASE")
    )
    if not db_name:
        raise ValueError("No se encontro base de datos activa. Usa connect_database o define DB_NAME.")
    return db_name


@app.tool
def list_databases() -> Dict[str, Any]:
    """
    Lista las bases de datos no plantilla disponibles en el servidor PostgreSQL.

    Returns:
        Diccionario con la llave `databases` y un arreglo de nombres.
    """
    conn = get_db_connection(database="postgres")
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT datname
                FROM pg_database
                WHERE datistemplate = false
                ORDER BY datname;
                """
            )
            rows = cur.fetchall()
        dbs = [row["datname"] for row in rows]
        return {"databases": dbs, "active_database": ACTIVE_DATABASE}
    finally:
        conn.close()


@app.tool
def get_active_database() -> Dict[str, Any]:
    """
    Retorna la base de datos activa en memoria del proceso.

    Returns:
        Diccionario con `active_database`.
    """
    return {
        "active_database": ACTIVE_DATABASE
        or RUNTIME_CONN_CONFIG.get("default_database")
        or _env("DB_NAME", "PGDATABASE")
    }


@app.tool
def set_connection_config(
    host: str,
    user: str,
    password: str,
    port: str = "5432",
    default_database: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Define credenciales de conexion en memoria del proceso MCP.

    Evita depender de variables de entorno en el cliente. La configuracion
    vive mientras el proceso del servidor este encendido.

    Args:
        host: Host de PostgreSQL.
        user: Usuario de PostgreSQL.
        password: Contrasena del usuario.
        port: Puerto de PostgreSQL.
        default_database: Base por defecto opcional para consultas.

    Returns:
        Configuracion activa sin exponer la contrasena.
    """
    global ACTIVE_DATABASE

    RUNTIME_CONN_CONFIG["host"] = host
    RUNTIME_CONN_CONFIG["user"] = user
    RUNTIME_CONN_CONFIG["password"] = password
    RUNTIME_CONN_CONFIG["port"] = str(port)
    _reset_connection_database(default_database)

    return {
        "configured": True,
        "host": RUNTIME_CONN_CONFIG["host"],
        "port": RUNTIME_CONN_CONFIG["port"],
        "user": RUNTIME_CONN_CONFIG["user"],
        "default_database": RUNTIME_CONN_CONFIG.get("default_database"),
    }


@app.tool
def get_connection_config_status() -> Dict[str, Any]:
    """
    Muestra el estado de configuracion sin revelar secretos.

    Returns:
        Estado de configuracion de host, puerto, usuario y password.
    """
    return {
        "host": _cfg("host", "DB_HOST", "PGHOST", default="localhost"),
        "port": _cfg("port", "DB_PORT", "PGPORT", default="5432"),
        "user": _cfg("user", "DB_USER", "PGUSER"),
        "password_configured": bool(_cfg("password", "DB_PASS", "PGPASSWORD")),
        "database_resolved": ACTIVE_DATABASE
        or RUNTIME_CONN_CONFIG.get("default_database")
        or _env("DB_NAME", "PGDATABASE"),
    }


@app.tool
def save_connection(
    alias: str,
    host: str,
    user: str,
    password: str,
    port: str = "5432",
    default_database: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Guarda un perfil de conexion cifrado en disco.

    Requiere MCP_MASTER_KEY para cifrar la contrasena.
    """
    fernet = _get_fernet()
    encrypted_password = fernet.encrypt(password.encode("utf-8")).decode("utf-8")

    with _connections_store_lock():
        store = _read_connections_store()
        store["connections"][alias] = {
            "host": host,
            "user": user,
            "port": str(port),
            "default_database": default_database,
            "password": encrypted_password,
        }
        _write_connections_store(store)

    return {
        "saved": True,
        "alias": alias,
        "host": host,
        "user": user,
        "port": str(port),
        "default_database": default_database,
        "store_file": str(CONNECTIONS_FILE),
    }


@app.tool
def list_connections() -> Dict[str, Any]:
    """Lista aliases de conexion guardados sin exponer secretos."""
    store = _read_connections_store()
    items = []
    for alias, cfg in sorted(store["connections"].items()):
        items.append(
            {
                "alias": alias,
                "host": cfg.get("host"),
                "user": cfg.get("user"),
                "port": cfg.get("port"),
                "default_database": cfg.get("default_database"),
            }
        )

    return {
        "connections": items,
        "count": len(items),
        "store_file": str(CONNECTIONS_FILE),
    }


@app.tool
def use_connection(alias: str) -> Dict[str, Any]:
    """Carga un perfil guardado y lo activa en memoria para la sesion MCP."""
    global ACTIVE_DATABASE

    store = _read_connections_store()
    cfg = store["connections"].get(alias)
    if not cfg:
        raise ValueError(f"No existe conexion guardada con alias '{alias}'.")

    password = _decrypt_connection_payload(cfg["password"])
    RUNTIME_CONN_CONFIG["host"] = cfg["host"]
    RUNTIME_CONN_CONFIG["user"] = cfg["user"]
    RUNTIME_CONN_CONFIG["password"] = password
    RUNTIME_CONN_CONFIG["port"] = str(cfg.get("port", "5432"))
    _reset_connection_database(cfg.get("default_database"))

    return {
        "active_alias": alias,
        "host": RUNTIME_CONN_CONFIG["host"],
        "port": RUNTIME_CONN_CONFIG["port"],
        "user": RUNTIME_CONN_CONFIG["user"],
        "active_database": ACTIVE_DATABASE or RUNTIME_CONN_CONFIG.get("default_database"),
    }


@app.tool
def remove_connection(alias: str) -> Dict[str, Any]:
    """Elimina un alias de conexion persistente."""
    with _connections_store_lock():
        store = _read_connections_store()
        if alias not in store["connections"]:
            raise ValueError(f"No existe conexion guardada con alias '{alias}'.")

        del store["connections"][alias]
        _write_connections_store(store)
    return {"removed": True, "alias": alias}


def _execute_read_query(
    query: str,
    params: Optional[list[Any]],
    database: Optional[str],
    timeout_ms: int,
    cursor_name: str,
) -> Dict[str, Any]:
    _validate_read_only_sql(query)
    target_database = _resolve_database(database)
    safe_timeout = max(1000, min(timeout_ms, 120000))
    conn = get_db_connection(database=target_database)
    try:
        with conn:
            with conn.cursor() as timeout_cur:
                timeout_cur.execute("SET LOCAL statement_timeout = %s", (safe_timeout,))
            with conn.cursor(name=cursor_name) as cur:
                if params is None:
                    cur.execute(query)
                else:
                    cur.execute(query, params)
                description = cur.description
                rows, row_count, rows_limited = _fetch_limited_rows(cur)
            source_sensitive_columns = _sensitive_source_aliases(conn, description)
            masked_rows = _mask_sensitive_rows(
                rows,
                source_sensitive_columns=source_sensitive_columns,
            )
        return {
            "database": target_database,
            "timeout_ms": safe_timeout,
            "row_count": row_count,
            "rows": masked_rows,
            "rows_limited": rows_limited,
            "masked_sensitive_fields": True,
        }
    finally:
        conn.close()


@app.tool
def run_query(
    query: str,
    database: Optional[str] = None,
    timeout_ms: int = 15000,
) -> Dict[str, Any]:
    """Ejecuta una consulta SQL de solo lectura (SELECT/WITH)."""
    return _execute_read_query(query, None, database, timeout_ms, "mcp_run_query")


@app.tool
def run_query_safe(
    query: str,
    params: Optional[list[Any]] = None,
    database: Optional[str] = None,
    timeout_ms: int = 15000,
) -> Dict[str, Any]:
    """Ejecuta una consulta parametrizada de solo lectura con timeout."""
    return _execute_read_query(query, params or [], database, timeout_ms, "mcp_run_query_safe")


@app.tool
def connect_database(database: str) -> Dict[str, Any]:
    """
    Define una base de datos activa para futuras consultas.

    Esta funcion valida la conexion a la base solicitada antes de guardarla
    como activa en memoria del proceso MCP.

    Args:
        database: Nombre de la base de datos a activar.

    Returns:
        Diccionario con `active_database` y `connected`.

    Raises:
        psycopg2.Error: Si no se puede conectar a la base indicada.
    """
    global ACTIVE_DATABASE

    available = list_databases()["databases"]
    if database not in available:
        raise ValueError(f"La base '{database}' no existe o no es accesible. Disponibles: {available}")

    conn = get_db_connection(database=database)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok;")
            cur.fetchone()
    finally:
        conn.close()

    ACTIVE_DATABASE = database
    return {"active_database": ACTIVE_DATABASE, "connected": True}


@app.tool
def list_tables(schema: str = "public", database: Optional[str] = None) -> Dict[str, Any]:
    """
    Lista tablas de un esquema en la base seleccionada.

    Args:
        schema: Esquema a consultar (por defecto `public`).
        database: Base destino opcional.

    Returns:
        Diccionario con `database`, `schema` y `tables`.
    """
    target_database = _resolve_database(database)
    conn = get_db_connection(database=target_database)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = %s
                  AND table_type = 'BASE TABLE'
                ORDER BY table_name;
                """,
                (schema,),
            )
            rows = cur.fetchall()
        return {
            "database": target_database,
            "schema": schema,
            "tables": [row["table_name"] for row in rows],
        }
    finally:
        conn.close()


@app.tool
def list_schemas(database: Optional[str] = None) -> Dict[str, Any]:
    """
    Lista esquemas disponibles excluyendo internos de PostgreSQL.
    """
    target_database = _resolve_database(database)
    conn = get_db_connection(database=target_database)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT schema_name
                FROM information_schema.schemata
                WHERE schema_name NOT IN ('information_schema')
                  AND left(schema_name, 3) <> 'pg_'
                ORDER BY schema_name;
                """
            )
            rows = cur.fetchall()

        return {
            "database": target_database,
            "schemas": [row["schema_name"] for row in rows],
        }
    finally:
        conn.close()


@app.tool
def describe_foreign_keys(
    table_name: str,
    schema: str = "public",
    database: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Lista llaves foraneas de una tabla y su referencia.
    """
    target_database = _resolve_database(database)
    conn = get_db_connection(database=target_database)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    con.conname AS constraint_name,
                    src_att.attname AS column_name,
                    dst_ns.nspname AS foreign_table_schema,
                    dst.relname AS foreign_table_name,
                    dst_att.attname AS foreign_column_name
                FROM pg_constraint con
                JOIN pg_class src ON src.oid = con.conrelid
                JOIN pg_namespace src_ns ON src_ns.oid = src.relnamespace
                JOIN pg_class dst ON dst.oid = con.confrelid
                JOIN pg_namespace dst_ns ON dst_ns.oid = dst.relnamespace
                JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS src_key(attnum, ord)
                  ON TRUE
                JOIN LATERAL unnest(con.confkey) WITH ORDINALITY AS dst_key(attnum, ord)
                  ON dst_key.ord = src_key.ord
                JOIN pg_attribute src_att
                  ON src_att.attrelid = src.oid
                 AND src_att.attnum = src_key.attnum
                JOIN pg_attribute dst_att
                  ON dst_att.attrelid = dst.oid
                 AND dst_att.attnum = dst_key.attnum
                WHERE con.contype = 'f'
                  AND src_ns.nspname = %s
                  AND src.relname = %s
                ORDER BY con.conname, src_key.ord;
                """,
                (schema, table_name),
            )
            rows = cur.fetchall()

        return {
            "database": target_database,
            "schema": schema,
            "table": table_name,
            "foreign_keys": rows,
            "foreign_key_count": len(rows),
        }
    finally:
        conn.close()


@app.tool
def describe_table(table_name: str, schema: str = "public", database: Optional[str] = None) -> Dict[str, Any]:
    """
    Describe columnas y metadatos de una tabla.

    Args:
        table_name: Nombre de la tabla.
        schema: Esquema donde se encuentra la tabla.
        database: Base destino opcional.

    Returns:
        Diccionario con columnas, llaves primarias y total de columnas.
    """
    target_database = _resolve_database(database)
    conn = get_db_connection(database=target_database)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    c.column_name,
                    c.data_type,
                    c.is_nullable,
                    c.column_default,
                    c.character_maximum_length,
                    c.numeric_precision,
                    c.numeric_scale,
                    c.ordinal_position
                FROM information_schema.columns c
                WHERE c.table_schema = %s
                  AND c.table_name = %s
                ORDER BY c.ordinal_position;
                """,
                (schema, table_name),
            )
            columns = cur.fetchall()

            if not columns:
                raise ValueError(f"La tabla '{schema}.{table_name}' no existe o no es accesible.")

            cur.execute(
                """
                SELECT kcu.column_name
                FROM information_schema.table_constraints tc
                JOIN information_schema.key_column_usage kcu
                  ON tc.constraint_name = kcu.constraint_name
                 AND tc.table_schema = kcu.table_schema
                 AND tc.table_name = kcu.table_name
                WHERE tc.constraint_type = 'PRIMARY KEY'
                  AND tc.table_schema = %s
                  AND tc.table_name = %s
                ORDER BY kcu.ordinal_position;
                """,
                (schema, table_name),
            )
            pk_rows = cur.fetchall()
            primary_keys = [row["column_name"] for row in pk_rows]

        return {
            "database": target_database,
            "schema": schema,
            "table": table_name,
            "primary_keys": primary_keys,
            "column_count": len(columns),
            "columns": columns,
        }
    finally:
        conn.close()


@app.tool
def sample_table(
    table_name: str,
    schema: str = "public",
    limit: int = 20,
    database: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Obtiene una muestra de filas de una tabla sin escribir SQL manual.

    Args:
        table_name: Nombre de tabla.
        schema: Esquema de la tabla.
        limit: Numero de filas a retornar (maximo 200).
        database: Base destino opcional.

    Returns:
        Diccionario con filas de muestra y metadatos basicos.
    """
    target_database = _resolve_database(database)
    safe_limit = max(1, min(limit, MAX_DEFAULT_ROWS))
    conn = get_db_connection(database=target_database)
    try:
        with conn.cursor() as cur:
            query = sql.SQL("SELECT * FROM {}.{} LIMIT %s").format(
                sql.Identifier(schema),
                sql.Identifier(table_name),
            )
            cur.execute(query, (safe_limit,))
            rows = cur.fetchall()
            masked_rows = _mask_sensitive_rows(rows)
        return {
            "database": target_database,
            "schema": schema,
            "table": table_name,
            "limit": safe_limit,
            "row_count": len(rows),
            "rows": masked_rows,
            "masked_sensitive_fields": True,
        }
    finally:
        conn.close()


@app.tool
def search_tables(pattern: str, schema: str = "public", database: Optional[str] = None) -> Dict[str, Any]:
    """
    Busca tablas por patron usando ILIKE.

    Args:
        pattern: Texto o patron (ej: user, %user%, cliente).
        schema: Esquema a consultar.
        database: Base destino opcional.

    Returns:
        Diccionario con coincidencias ordenadas.
    """
    target_database = _resolve_database(database)
    like_pattern = pattern if ("%" in pattern or "_" in pattern) else f"%{pattern}%"
    conn = get_db_connection(database=target_database)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = %s
                  AND table_type = 'BASE TABLE'
                  AND table_name ILIKE %s
                ORDER BY table_name;
                """,
                (schema, like_pattern),
            )
            rows = cur.fetchall()
        return {
            "database": target_database,
            "schema": schema,
            "pattern": like_pattern,
            "matches": [row["table_name"] for row in rows],
        }
    finally:
        conn.close()


@app.tool
def explain_query(
    query: str,
    analyze: bool = False,
    params: Optional[list[Any]] = None,
    database: Optional[str] = None,
    timeout_ms: int = 15000,
) -> Dict[str, Any]:
    """
    Obtiene plan de ejecucion de una consulta de lectura.
    """
    _validate_read_only_sql(query)
    target_database = _resolve_database(database)
    safe_timeout = max(1000, min(timeout_ms, 120000))
    prefix = "EXPLAIN (ANALYZE, FORMAT JSON) " if analyze else "EXPLAIN (FORMAT JSON) "

    conn = get_db_connection(database=target_database)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL statement_timeout = %s", (safe_timeout,))
                cur.execute(prefix + query, params or [])
                plan_row = cur.fetchone()

        return {
            "database": target_database,
            "analyze": analyze,
            "timeout_ms": safe_timeout,
            "plan": plan_row["QUERY PLAN"] if plan_row else None,
        }
    finally:
        conn.close()


@app.tool
def count_rows(
    table_name: str,
    schema: str = "public",
    where: Optional[str] = None,
    params: Optional[list[Any]] = None,
    database: Optional[str] = None,
    timeout_ms: int = 15000,
) -> Dict[str, Any]:
    """
    Cuenta filas de una tabla con filtro opcional.
    """
    target_database = _resolve_database(database)
    safe_timeout = max(1000, min(timeout_ms, 120000))
    base_query = sql.SQL("SELECT COUNT(*) AS total FROM {}.{}").format(
        sql.Identifier(schema),
        sql.Identifier(table_name),
    )

    if where:
        if DANGEROUS_SQL_KEYWORDS.intersection(_validate_single_statement(where)):
            raise ValueError("El filtro WHERE contiene keywords bloqueadas por seguridad.")
        final_query = base_query + sql.SQL(" WHERE ") + sql.SQL(where)
    else:
        final_query = base_query

    conn = get_db_connection(database=target_database)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL statement_timeout = %s", (safe_timeout,))
                cur.execute(final_query, params or [])
                row = cur.fetchone()

        return {
            "database": target_database,
            "schema": schema,
            "table": table_name,
            "where": where,
            "total": row["total"] if row else 0,
            "timeout_ms": safe_timeout,
        }
    finally:
        conn.close()


def run() -> None:
    """Punto de entrada CLI del servidor MCP."""
    try:
        app.run(transport="stdio")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    run()
