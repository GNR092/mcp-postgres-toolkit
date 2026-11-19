import importlib.util
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet as RealFernet, InvalidToken as RealInvalidToken


class SQLFragment:
    def __init__(self, value):
        self.value = value

    def format(self, *args):
        return SQLFragment(self.value.format(*(str(arg) for arg in args)))

    def __add__(self, other):
        return SQLFragment(self.value + str(other))

    def __str__(self):
        return self.value


def quote_identifier(value):
    return SQLFragment('"' + value.replace('"', '""') + '"')


class FakeColumn:
    def __init__(self, name, table_oid=None, table_column=None):
        self.name = name
        self.table_oid = table_oid
        self.table_column = table_column

    def __getitem__(self, index):
        if index == 0:
            return self.name
        raise IndexError(index)


class FakeCursor:
    def __init__(self, connection, name=None):
        self.connection = connection
        self.name = name
        self.query = ""
        self.description = None
        self.row_offset = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=None):
        self.query = str(query)
        self.connection.events.append(("execute", self.query, params))
        if "FROM pg_catalog.pg_attribute" not in self.query:
            self.description = self.connection.description

    def fetchall(self):
        self.connection.events.append(("fetchall", self.query))
        if "FROM pg_catalog.pg_attribute" in self.query:
            return self.connection.attribute_rows
        if "pg_database" in self.query:
            return [{"datname": "test"}]
        if "key_column_usage" in self.query:
            return [{"column_name": "id"}]
        if "information_schema.columns" in self.query:
            return [{"column_name": "id"}]
        if "information_schema.schemata" in self.query:
            return [{"schema_name": "public"}]
        if "pg_constraint" in self.query:
            return [
                {
                    "constraint_name": "fk_parent",
                    "column_name": "parent_id",
                    "foreign_table_schema": "other_schema",
                    "foreign_table_name": "parent",
                    "foreign_column_name": "id",
                }
            ]
        return [{"value": 1}]

    def fetchone(self):
        if "EXPLAIN" in self.query:
            return {"QUERY PLAN": []}
        if "COUNT(*)" in self.query:
            return {"total": 1}
        return None

    def fetchmany(self, size=None):
        self.connection.events.append(("fetchmany", self.name, size))
        batch = self.connection.rows[self.row_offset : self.row_offset + size]
        self.row_offset += len(batch)
        return batch


class FakeConnection:
    def __init__(
        self,
        fail_session=False,
        rows=None,
        description=None,
        attribute_rows=None,
    ):
        self.events = []
        self.fail_session = fail_session
        self.closed = False
        self.rows = rows or []
        self.description = description
        self.attribute_rows = attribute_rows or []

    def set_session(self, **kwargs):
        self.events.append(("set_session", kwargs))
        if self.fail_session:
            raise RuntimeError("set_session failed")

    def cursor(self, name=None):
        self.events.append(("cursor", name))
        return FakeCursor(self, name=name)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def close(self):
        self.closed = True


def load_main():
    fastmcp = types.ModuleType("fastmcp")

    class FastMCP:
        def __init__(self, *_):
            pass

        def tool(self, function):
            return function

        def run(self):
            pass

    fastmcp.FastMCP = FastMCP
    psycopg2 = types.ModuleType("psycopg2")
    psycopg2.connect = None
    psycopg2.sql = types.SimpleNamespace(
        SQL=lambda value: SQLFragment(value),
        Identifier=quote_identifier,
    )
    extras = types.ModuleType("psycopg2.extras")
    extras.RealDictCursor = object
    psycopg2.extras = extras
    cryptography = types.ModuleType("cryptography")
    fernet = types.ModuleType("cryptography.fernet")
    fernet.Fernet = object
    fernet.InvalidToken = type("InvalidToken", (Exception,), {})
    cryptography.fernet = fernet

    modules = {
        "fastmcp": fastmcp,
        "psycopg2": psycopg2,
        "psycopg2.extras": extras,
        "cryptography": cryptography,
        "cryptography.fernet": fernet,
    }
    with patch.dict(sys.modules, modules):
        path = Path(__file__).resolve().parents[1] / "main.py"
        spec = importlib.util.spec_from_file_location("_mcp_postgres_toolkit_tested", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


main = load_main()


class ReadOnlyConnectionTests(unittest.TestCase):
    def test_connection_factory_uses_five_second_connect_timeout(self):
        connection = FakeConnection()
        with patch.object(main.psycopg2, "connect", return_value=connection) as connect:
            result = main.get_db_connection(database="test")

        self.assertIs(result, connection)
        self.assertEqual(connect.call_args.kwargs["connect_timeout"], 5)
        self.assertEqual(
            connect.call_args.kwargs["options"],
            "-c statement_timeout=15000",
        )

    def test_all_database_tools_use_the_read_only_connection_factory(self):
        connections = []

        def connect(**_):
            connection = FakeConnection()
            connections.append(connection)
            return connection

        with patch.object(main.psycopg2, "connect", side_effect=connect):
            main.run_query("SELECT 1", database="test")
            main.run_query_safe("SELECT 1", database="test")
            main.explain_query("SELECT 1", analyze=True, database="test")
            main.count_rows("items", database="test")
            main.describe_foreign_keys("items", database="test")

        self.assertEqual(len(connections), 5)
        for connection in connections:
            self.assertEqual(connection.events[0], ("set_session", {"readonly": True}))
            self.assertTrue(any(event[0] == "cursor" for event in connection.events))

    def test_connection_is_closed_when_read_only_setup_fails(self):
        connection = FakeConnection(fail_session=True)
        with patch.object(main.psycopg2, "connect", return_value=connection):
            with self.assertRaisesRegex(RuntimeError, "set_session failed"):
                main.get_db_connection(database="test")

        self.assertTrue(connection.closed)


class TransportTests(unittest.TestCase):
    def test_entry_point_forces_stdio_transport(self):
        with patch.object(main.app, "run") as run:
            main.run()

        run.assert_called_once_with(transport="stdio")


class ConnectionStoreTests(unittest.TestCase):
    def test_store_lock_serializes_writers_and_atomic_store_stays_valid(self):
        first_locked = threading.Event()
        release_first = threading.Event()
        second_attempting = threading.Event()
        second_locked = threading.Event()

        def hold_lock():
            with main._connections_store_lock():
                first_locked.set()
                release_first.wait(2)

        def wait_for_lock():
            first_locked.wait(2)
            second_attempting.set()
            with main._connections_store_lock():
                second_locked.set()

        with tempfile.TemporaryDirectory() as temp_dir:
            store_path = Path(temp_dir) / "connections.json"
            with patch.object(main, "CONNECTIONS_FILE", store_path):
                first = threading.Thread(target=hold_lock)
                second = threading.Thread(target=wait_for_lock)
                first.start()
                self.assertTrue(first_locked.wait(2))
                second.start()
                self.assertTrue(second_attempting.wait(2))
                self.assertFalse(second_locked.wait(0.05))
                release_first.set()
                first.join(2)
                second.join(2)

                main._write_connections_store({"connections": {"one": {}}})
                self.assertEqual(
                    json.loads(store_path.read_text(encoding="utf-8")),
                    {"connections": {"one": {}}},
                )
                self.assertFalse(second.is_alive())
                self.assertFalse(first.is_alive())
                self.assertTrue(second_locked.is_set())
                self.assertEqual(list(Path(temp_dir).glob("*.tmp")), [])


class ConnectionEncryptionTests(unittest.TestCase):
    def test_saved_password_is_encrypted_and_wrong_key_does_not_change_store(self):
        old_active_database = main.ACTIVE_DATABASE
        old_runtime_config = main.RUNTIME_CONN_CONFIG.copy()
        password = "unmistakable-profile-secret"
        key = RealFernet.generate_key().decode("ascii")
        wrong_key = RealFernet.generate_key().decode("ascii")

        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                store_path = Path(temp_dir) / "connections.json"
                with (
                    patch.object(main, "CONNECTIONS_FILE", store_path),
                    patch.object(main, "Fernet", RealFernet),
                    patch.object(main, "InvalidToken", RealInvalidToken),
                    patch.dict(os.environ, {"MCP_MASTER_KEY": key}, clear=True),
                ):
                    main.save_connection(
                        "test",
                        host="localhost",
                        user="reader",
                        password=password,
                        default_database="app",
                    )
                    stored = store_path.read_text(encoding="utf-8")
                    encrypted_password = json.loads(stored)["connections"]["test"]["password"]
                    self.assertNotIn(password, stored)
                    self.assertNotEqual(encrypted_password, password)

                    main.use_connection("test")
                    self.assertEqual(main.RUNTIME_CONN_CONFIG["password"], password)

                    with patch.dict(
                        os.environ,
                        {"MCP_MASTER_KEY": wrong_key},
                        clear=True,
                    ), self.assertRaisesRegex(ValueError, "MCP_MASTER_KEY"):
                        main.use_connection("test")

                    self.assertEqual(store_path.read_text(encoding="utf-8"), stored)
        finally:
            main.ACTIVE_DATABASE = old_active_database
            main.RUNTIME_CONN_CONFIG.clear()
            main.RUNTIME_CONN_CONFIG.update(old_runtime_config)


class ActiveDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.old_active_database = main.ACTIVE_DATABASE
        self.old_runtime_config = main.RUNTIME_CONN_CONFIG.copy()

    def tearDown(self):
        main.ACTIVE_DATABASE = self.old_active_database
        main.RUNTIME_CONN_CONFIG.clear()
        main.RUNTIME_CONN_CONFIG.update(self.old_runtime_config)

    def test_set_connection_config_uses_new_default_not_previous_profile(self):
        main.ACTIVE_DATABASE = "old-active"
        main.RUNTIME_CONN_CONFIG["default_database"] = "old-default"

        result = main.set_connection_config(
            host="new-host",
            user="new-user",
            password="secret",
            default_database="new-default",
        )

        self.assertEqual(main.ACTIVE_DATABASE, "new-default")
        self.assertEqual(main._resolve_database(), "new-default")
        self.assertEqual(result["default_database"], "new-default")

    def test_profile_without_default_uses_environment_or_requires_connect_database(self):
        main.ACTIVE_DATABASE = "old-active"
        main.RUNTIME_CONN_CONFIG["default_database"] = "old-default"
        with patch.dict(os.environ, {"PGDATABASE": "env-default"}, clear=True):
            main.set_connection_config("new-host", "new-user", "secret")
            self.assertEqual(main.ACTIVE_DATABASE, "env-default")
            self.assertEqual(main.get_active_database()["active_database"], "env-default")
            self.assertNotIn("default_database", main.RUNTIME_CONN_CONFIG)

        with patch.dict(os.environ, {}, clear=True):
            main.set_connection_config("another-host", "another-user", "secret")
            self.assertIsNone(main.get_active_database()["active_database"])
            with self.assertRaisesRegex(ValueError, "No se encontro base de datos"):
                main._resolve_database()

    def test_use_connection_clears_old_profile_database(self):
        main.ACTIVE_DATABASE = "old-active"
        main.RUNTIME_CONN_CONFIG["default_database"] = "old-default"
        saved = {
            "connections": {
                "new-profile": {
                    "host": "new-host",
                    "user": "new-user",
                    "port": "5433",
                    "default_database": None,
                    "password": "encrypted",
                }
            }
        }
        with (
            patch.object(main, "_read_connections_store", return_value=saved),
            patch.object(main, "_decrypt_connection_payload", return_value="secret"),
            patch.dict(os.environ, {"DB_NAME": "env-default"}, clear=True),
        ):
            result = main.use_connection("new-profile")

        self.assertEqual(result["active_database"], "env-default")
        self.assertEqual(main.ACTIVE_DATABASE, "env-default")
        self.assertNotIn("default_database", main.RUNTIME_CONN_CONFIG)


class ForeignKeyTests(unittest.TestCase):
    def test_query_uses_constraint_oids_and_pairs_composite_columns_by_ordinal(self):
        connection = FakeConnection()
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.describe_foreign_keys("child", schema="app", database="test")

        query = next(event[1] for event in connection.events if event[0] == "execute")
        self.assertIn("FROM pg_constraint con", query)
        self.assertIn("src.oid = con.conrelid", query)
        self.assertIn("dst.oid = con.confrelid", query)
        self.assertEqual(query.count("WITH ORDINALITY"), 2)
        self.assertIn("dst_key.ord = src_key.ord", query)
        self.assertIn("dst_ns.nspname AS foreign_table_schema", query)
        self.assertEqual(result["foreign_keys"][0]["foreign_table_schema"], "other_schema")


class SQLValidationTests(unittest.TestCase):
    def test_validator_ignores_literals_comments_and_quoted_identifiers(self):
        for query in (
            "SELECT 'delete; drop table users' AS status",
            'SELECT "delete" FROM users -- DROP TABLE users;\n',
            "SELECT $$delete; drop table users$$ AS status",
            "SELECT E'escaped \\' delete; drop' AS status",
        ):
            with self.subTest(query=query):
                main._validate_read_only_sql(query)

    def test_validator_rejects_multiple_statements_and_write_ctes(self):
        for query in (
            "SELECT 1; SELECT 2",
            "WITH removed AS (DELETE FROM users RETURNING id) SELECT * FROM removed",
            "SELECT 1 /* ; */; DROP TABLE users",
        ):
            with self.subTest(query=query), self.assertRaises(ValueError):
                main._validate_read_only_sql(query)

    def test_count_rows_where_filter_ignores_blocked_words_in_literals(self):
        connection = FakeConnection()
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.count_rows(
                "users",
                where="status = 'delete;'",
                database="test",
            )

        self.assertEqual(result["total"], 1)
        self.assertTrue(
            any(
                event[0] == "execute" and "status = 'delete;'" in event[1]
                for event in connection.events
            )
        )


class IntrospectionQueryTests(unittest.TestCase):
    def test_sample_table_escapes_identifier_quotes(self):
        connection = FakeConnection()
        with patch.object(main.psycopg2, "connect", return_value=connection):
            main.sample_table('users" JOIN secrets ON true --', database="test")

        query = next(event[1] for event in connection.events if event[0] == "execute")
        self.assertIn('"users"" JOIN secrets ON true --"', query)
        self.assertNotIn('"users" JOIN secrets', query)

    def test_primary_key_join_includes_table_name(self):
        connection = FakeConnection()
        with patch.object(main.psycopg2, "connect", return_value=connection):
            main.describe_table("items", schema="app", database="test")

        query = next(
            event[1]
            for event in connection.events
            if event[0] == "execute" and "key_column_usage" in event[1]
        )
        self.assertIn("tc.table_name = kcu.table_name", query)

    def test_schema_filter_uses_literal_prefix(self):
        connection = FakeConnection()
        with patch.object(main.psycopg2, "connect", return_value=connection):
            main.list_schemas(database="test")

        query = next(event[1] for event in connection.events if event[0] == "execute")
        self.assertIn("left(schema_name, 3) <> 'pg_'", query)
        self.assertNotIn("NOT LIKE 'pg_%'", query)


class BoundedQueryTests(unittest.TestCase):
    def test_run_query_at_limit_is_not_marked_limited(self):
        connection = FakeConnection(rows=[{"value": value} for value in range(200)])
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.run_query("SELECT value", database="test")

        self.assertEqual(result["row_count"], main.MAX_DEFAULT_ROWS)
        self.assertFalse(result["rows_limited"])
        self.assertEqual(
            [event[2] for event in connection.events if event[0] == "fetchmany"],
            [main.MAX_DEFAULT_ROWS + 1],
        )

    def test_run_query_streams_rows_and_clamps_timeout(self):
        connection = FakeConnection(rows=[{"value": value} for value in range(205)])
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.run_query("SELECT value", database="test", timeout_ms=999999)

        self.assertEqual(result["timeout_ms"], 120000)
        self.assertEqual(result["row_count"], 200)
        self.assertTrue(result["rows_limited"])
        self.assertEqual(len(result["rows"]), main.MAX_DEFAULT_ROWS)
        self.assertFalse(any(event[0] == "fetchall" for event in connection.events))
        self.assertTrue(any(event[:2] == ("cursor", "mcp_run_query") for event in connection.events))
        self.assertEqual(
            [event[2] for event in connection.events if event[0] == "fetchmany"],
            [main.MAX_DEFAULT_ROWS + 1],
        )
        self.assertIn(("execute", "SET LOCAL statement_timeout = %s", (120000,)), connection.events)

    def test_run_query_safe_streams_rows_and_clamps_timeout(self):
        connection = FakeConnection(rows=[{"value": value} for value in range(201)])
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.run_query_safe("SELECT value", database="test", timeout_ms=10)

        self.assertEqual(result["timeout_ms"], 1000)
        self.assertEqual(result["row_count"], 200)
        self.assertTrue(result["rows_limited"])
        self.assertEqual(len(result["rows"]), main.MAX_DEFAULT_ROWS)
        self.assertFalse(any(event[0] == "fetchall" for event in connection.events))
        self.assertTrue(
            any(event[:2] == ("cursor", "mcp_run_query_safe") for event in connection.events)
        )
        self.assertEqual(
            [event[2] for event in connection.events if event[0] == "fetchmany"],
            [main.MAX_DEFAULT_ROWS + 1],
        )


class SensitiveAliasTests(unittest.TestCase):
    def test_run_query_masks_alias_using_source_column_metadata(self):
        connection = FakeConnection(
            rows=[{"dato": "secreto"}],
            description=[FakeColumn("dato", table_oid=42, table_column=3)],
            attribute_rows=[{"attrelid": 42, "attnum": 3, "attname": "password"}],
        )
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.run_query("SELECT password AS dato FROM users", database="test")

        self.assertEqual(result["rows"], [{"dato": "***"}])
        lookups = [
            event
            for event in connection.events
            if event[0] == "execute" and "pg_catalog.pg_attribute" in event[1]
        ]
        self.assertEqual(len(lookups), 1)
        self.assertEqual(lookups[0][2], (42, 3))

    def test_run_query_safe_masks_alias_using_source_column_metadata(self):
        connection = FakeConnection(
            rows=[{"dato": "secreto"}],
            description=[FakeColumn("dato", table_oid=42, table_column=3)],
            attribute_rows=[{"attrelid": 42, "attnum": 3, "attname": "password"}],
        )
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.run_query_safe(
                "SELECT password AS dato FROM users WHERE id = %s",
                params=[1],
                database="test",
            )

        self.assertEqual(result["rows"], [{"dato": "***"}])
        self.assertIn(
            ("execute", "SELECT password AS dato FROM users WHERE id = %s", [1]),
            connection.events,
        )

    def test_duplicate_aliases_batch_sources_and_ignore_missing_or_invalid_metadata(self):
        connection = FakeConnection(
            rows=[
                {
                    "dato": "secreto",
                    "missing": "sin metadatos",
                    "bad_oid": "oid no válido",
                    "bad_attnum": "attnum no válido",
                }
            ],
            description=[
                FakeColumn("dato", table_oid=42, table_column=3),
                FakeColumn("dato", table_oid=7, table_column=1),
                FakeColumn("missing"),
                FakeColumn("bad_oid", table_oid="42", table_column=3),
                FakeColumn("bad_attnum", table_oid=42, table_column=True),
            ],
            attribute_rows=[
                {"attrelid": 42, "attnum": 3, "attname": "password"},
                {"attrelid": 7, "attnum": 1, "attname": "public_name"},
            ],
        )
        with patch.object(main.psycopg2, "connect", return_value=connection):
            result = main.run_query("SELECT password AS dato FROM users", database="test")

        self.assertEqual(
            result["rows"],
            [
                {
                    "dato": "***",
                    "missing": "sin metadatos",
                    "bad_oid": "oid no válido",
                    "bad_attnum": "attnum no válido",
                }
            ],
        )
        lookups = [
            event
            for event in connection.events
            if event[0] == "execute" and "pg_catalog.pg_attribute" in event[1]
        ]
        self.assertEqual(len(lookups), 1)
        self.assertEqual(lookups[0][2], (42, 3, 7, 1))


class BuildScriptStaticTests(unittest.TestCase):
    def test_build_installs_wheel_only_into_project_environment(self):
        script = (Path(__file__).resolve().parents[1] / "build.sh").read_text(
            encoding="utf-8"
        )

        self.assertIn('build_dir="$(mktemp -d)"', script)
        self.assertIn('trap \'rm -rf "$build_dir"\' EXIT', script)
        self.assertIn('uv build --out-dir "$build_dir"', script)
        self.assertIn(
            'uv pip install --python .venv/bin/python --no-deps --reinstall "$build_dir"/*.whl',
            script,
        )
        self.assertNotIn("python3.13 -m pip", script)
        self.assertNotIn("dist", script)
        self.assertNotIn("0.1.0", script)


class LinuxBuildRequirementsTests(unittest.TestCase):
    def test_readme_documents_psycopg2_source_build_requirements(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(
            encoding="utf-8"
        )

        for requirement in (
            "psycopg2",
            "sdist en Linux",
            "compilador C",
            "headers de desarrollo del Python usado",
            "headers de desarrollo de libpq",
            "`pg_config` disponible en `PATH`",
            "Debian/Ubuntu",
            "build-essential python3-dev libpq-dev",
            "varían según la distribución",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, readme)


if __name__ == "__main__":
    unittest.main()
