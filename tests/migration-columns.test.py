"""Check explicit PostgreSQL column declarations for names that need secret-storage review."""
from collections import Counter
from itertools import chain
from pathlib import Path
import re
import tempfile
import unittest

MIGRATIONS = Path(__file__).resolve().parents[1] / "apps/gateway/enterprise_migrations"
SENSITIVE = re.compile("secret|token|password|credential|passwd|pwd|api_key|private_key|bearer|jwt|passphrase", re.I)


# Match quoted tokens before punctuation so embedded commas and keywords stay opaque.
LEXEME = re.compile(r"""[ \t\n\r\f\v]+|--[^\n]*|/\*|\$(?:[a-zA-Z_\x80-\U0010ffff][a-zA-Z_0-9\x80-\U0010ffff]*)?\$|[eE]'(?:\\.|''|[^'\\])*'|'(?:''|[^'])*'|"(?:""|[^"])*"|[a-zA-Z_\x80-\U0010ffff][a-zA-Z_0-9$\x80-\U0010ffff]*|.""", re.S)
BLOCK = re.compile(r"/\*|\*/")


def sql_tokens(sql):
    pos = 0
    lower_ascii = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
    while pos < len(sql):
        match = LEXEME.match(sql, pos)
        word = match[0]
        pos = match.end()
        if word[0] in " \t\n\r\f\v" or word.startswith("--"):
            continue
        if word == "/*":
            depth = 1
            for marker in BLOCK.finditer(sql, pos):
                depth += 1 if marker[0] == "/*" else -1
                if not depth:
                    pos = marker.end()
                    break
            else:
                raise ValueError("unterminated block comment")
            continue
        if word.startswith("$") and word.endswith("$") and len(word) >= 2:
            end = sql.index(word, pos)
            yield sql[match.start():end + len(word)]
            pos = end + len(word)
        elif word.startswith(('"', "'")) or word[:2].lower() == "e'":
            yield word
        else:
            yield word.translate(lower_ascii)


def supported_language(token):
    if token.startswith("$") and len(token) > 1:
        end = token.index("$", 1) + 1
        return token[end:-end] in ("plpgsql", "sql")
    if token[:2].lower() == "e'":
        token = token[1:]
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        token = token[1:-1]
    return token in ("plpgsql", "sql")


def standalone_body(statement, index):
    if index >= len(statement):
        return False
    word = statement[index]
    if word.startswith("'") and index + 1 < len(statement) and statement[index + 1].startswith("'"):
        # Newline-separated string fragments form one PostgreSQL literal.
        # A fragment on its own need not contain complete SQL.
        return False
    return word.startswith(("$", "'"))


def routine_bodies(statement):
    """Find literal bodies without treating a routine's SET options as LANGUAGE clauses."""
    # A nested statement may follow a PL/pgSQL BEGIN, THEN or ELSE.
    for i, word in enumerate(statement):
        if word == "do":
            j = i + 1
            if statement[j:j + 1] == ["language"]:
                if j + 1 >= len(statement) or not supported_language(statement[j + 1]):
                    continue
                j += 2
            if standalone_body(statement, j):
                if statement[j + 1:j + 2] == ["language"] and not (
                    j + 2 < len(statement) and supported_language(statement[j + 2])
                ):
                    continue
                yield statement[j]
        elif word == "create":
            j = i + (3 if statement[i + 1:i + 3] == ["or", "replace"] else 1)
            if statement[j:j + 1] not in (["function"], ["procedure"]):
                continue
            depth = 0
            body = None
            supported = False
            for k in range(j + 1, len(statement) - 1):
                option, value = statement[k:k + 2]
                if option == "(":
                    depth += 1
                elif option == ")":
                    depth -= 1
                elif depth == 0:
                    # A complete LANGUAGE <supported name> clause selects a
                    # body. SET app.language TO and SET x TO language each
                    # consume the name as data and cannot reset that choice.
                    if option == "language" and supported_language(value):
                        supported = True
                    elif option == "as" and standalone_body(statement, k + 1):
                        body = value
            if supported and body:
                yield body


def ddl_tokens(sql):
    statement = []
    for word in chain(sql_tokens(sql), (";",)):
        if word != ";":
            statement.append(word)
            continue
        yield from statement
        yield ";"
        for quoted in routine_bodies(statement):
            if quoted.startswith("'"):
                body = quoted[1:-1].replace("''", "'")
            else:
                end = quoted.index("$", 1) + 1
                body = quoted[end:-end]
            yield from ddl_tokens(body)
            yield ";"
        statement.clear()



# Each item starts at the first table element or ALTER action, or after a
# comma outside expressions, type modifiers, subscripts and nested queries.
def items(words, start):
    depth = 0
    yield start
    for i in range(start, len(words)):
        word = words[i]
        if word == ";" or (word == ")" and depth == 0):
            break
        if word in ("(", "["):
            depth += 1
        elif word in (")", "]"):
            depth -= 1
        elif word == "," and depth == 0:
            yield i + 1


def columns(sql):
    # A terminator for lookahead also handles a final statement without a semicolon.
    words = list(ddl_tokens(sql)) + [";"] * 3
    for start, verb in enumerate(words):
        if verb not in ("create", "alter"):
            continue
        i = start + 1
        while words[i] in ("global", "local", "temporary", "temp", "unlogged"):
            i += 1
        if words[i] == "foreign":
            i += 1
        if words[i] != "table":
            continue
        i += 1
        clause = ["if", "not", "exists"] if verb == "create" else ["if", "exists"]
        if words[i:i + len(clause)] == clause:
            i += len(clause)
        if verb == "alter" and words[i] == "only":
            i += 1
        table = words[i]
        i += 1
        while words[i] == ".":
            table += "." + words[i + 1]
            i += 2
        if verb == "create":
            if words[i] != "(":
                continue
            i += 1
        elif words[i] == "*":
            i += 1
        for j in items(words, i):
            if verb == "alter":
                if words[j] == "rename":
                    j += 1 + (words[j + 1] == "column")
                    if words[j + 1] == "to" and SENSITIVE.search(words[j + 2]):
                        yield table, words[j + 2], "(rename)"
                    continue
                if words[j] != "add":
                    continue
                j += 1 + (words[j + 1] == "column")
                if words[j:j + 3] == ["if", "not", "exists"]:
                    j += 3
            if SENSITIVE.search(words[j]):
                yield table, words[j], words[j + 1]


# Each exception identifies a declaration and its first type token, or a rename.
REVIEWED = (
    # Inference key UUIDs for ownership, attribution and accounting.
    ("0001_enterprise.sql", "governance_reservations", "api_key_id", "uuid"),
    ("0001_enterprise.sql", "inference_executions", "api_key_id", "uuid"),
    ("0016_async_jobs.sql", "async_job_files", "api_key_id", "uuid"),
    ("0016_async_jobs.sql", "async_jobs", "api_key_id", "uuid"),
    ("0019_file_store.sql", "stored_files", "created_by_api_key_id", "uuid"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "api_key_id", "uuid"),
    ("0033_partition_archive.sql", "archived_budget_contributions", "api_key_id", "uuid"),
    ("0049_key_expiry_reminders.sql", "alert_events", "api_key_id", "uuid"),
    ("0080_access_review_keys.sql", "access_review_items", "api_key_id", "uuid"),
    ("0095_guardrail_events.sql", "guardrail_events", "api_key_id", "uuid"),
    # Lookup digests for inference keys, browser sessions, invitations and admin tokens.
    ("0001_enterprise.sql", "api_keys", "secret_hash", "bytea"),
    ("0001_enterprise.sql", "browser_sessions", "token_hash", "bytea"),
    ("0001_enterprise.sql", "workspace_invitations", "token_hash", "bytea"),
    ("0051_admin_api_tokens.sql", "admin_api_tokens", "secret_hash", "bytea"),
    # Configuration references for provider authentication, SMTP, webhook signing or a
    # batch route's metrics credential.
    ("0001_enterprise.sql", "provider_connections", "credential_ref", "text"),
    ("0010_installation_settings.sql", "installation_settings", "smtp_password_ref", "text"),
    ("0057_alert_webhooks.sql", "alert_webhook_destinations", "current_secret_ref", "text"),
    ("0057_alert_webhooks.sql", "alert_webhook_destinations", "previous_secret_ref", "text"),
    ("0107_batch_metrics_credential.sql", "deployment_batch_scheduling", "metrics_secret_ref", "text"),
    # Model token quantities, rate limits and usage aggregation counts.
    ("0001_enterprise.sql", "deployment_prices", "input_token_limit", "bigint"),
    ("0001_enterprise.sql", "deployment_prices", "output_token_limit", "bigint"),
    ("0001_enterprise.sql", "governance_reservations", "input_tokens", "bigint"),
    ("0001_enterprise.sql", "governance_reservations", "output_tokens", "bigint"),
    ("0001_enterprise.sql", "governance_reservations", "reserved_tokens", "bigint"),
    ("0001_enterprise.sql", "inference_executions", "input_tokens", "bigint"),
    ("0001_enterprise.sql", "inference_executions", "output_tokens", "bigint"),
    ("0001_enterprise.sql", "installation_policy", "tokens_per_minute", "bigint"),
    ("0001_enterprise.sql", "key_policies", "tokens_per_minute", "bigint"),
    ("0001_enterprise.sql", "monetary_ledger", "input_tokens", "bigint"),
    ("0001_enterprise.sql", "monetary_ledger", "output_tokens", "bigint"),
    ("0001_enterprise.sql", "workspace_local_policies", "tokens_per_minute", "bigint"),
    ("0001_enterprise.sql", "workspace_platform_policy_overrides", "tokens_per_minute", "bigint"),
    ("0001_enterprise.sql", "workspace_type_policies", "tokens_per_minute", "bigint"),
    ("0009_request_telemetry.sql", "inference_executions", "reasoning_tokens", "bigint"),
    ("0016_async_jobs.sql", "async_job_files", "output_token_sum", "bigint"),
    ("0017_realtime.sql", "realtime_responses", "cached_audio_tokens", "bigint"),
    ("0017_realtime.sql", "realtime_responses", "cached_text_tokens", "bigint"),
    ("0017_realtime.sql", "realtime_responses", "input_audio_tokens", "bigint"),
    ("0017_realtime.sql", "realtime_responses", "input_text_tokens", "bigint"),
    ("0017_realtime.sql", "realtime_responses", "output_audio_tokens", "bigint"),
    ("0017_realtime.sql", "realtime_responses", "output_text_tokens", "bigint"),
    ("0024_rate_counters.sql", "rate_minute_counters", "tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "cache_input_tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "cache_read_tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "input_tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "output_tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "priced_tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "tokens", "numeric"),
    ("0032_usage_rollups.sql", "usage_rollups_hourly", "unknown_token_attempts", "bigint"),
    # Time to first generated model token, measured in milliseconds.
    ("0009_request_telemetry.sql", "inference_executions", "time_to_first_token_ms", "bigint"),
    # Internal claim and outbox lease identifiers used to fence worker writes.
    ("0050_alert_recipient_outbox.sql", "alert_recipient_outbox", "lease_token", "uuid"),
    ("0057_alert_webhooks.sql", "alert_webhook_outbox", "lease_token", "uuid"),
    ("0063_report_generation.sql", "report_generation_claims", "token", "uuid"),
    ("0063_report_generation.sql", "report_generation_outcomes", "claim_token", "uuid"),
    ("0063_report_generation.sql", "report_runs", "claim_token", "uuid"),
    # Foreign keys to admin_api_tokens.id for audit attribution.
    ("0052_admin_token_audit.sql", "admin_token_attempts", "token_id", "uuid"),
    ("0052_admin_token_audit.sql", "audit_events", "admin_token_id", "uuid"),
    # Expiry of the previous webhook signing reference during rotation.
    ("0057_alert_webhooks.sql", "alert_webhook_destinations", "previous_secret_until", "timestamptz"),
    # An image edit's image input token count (#50), a usage figure.
    ("0104_image_input_tokens.sql", "governance_reservations", "input_image_tokens", "bigint"),
)


def problems(directory, reviewed=REVIEWED):
    files = sorted(directory.glob("*.sql"))
    if not files:
        raise ValueError(f"no migration SQL in {directory}")
    found = Counter((file.name, *column) for file in files
                    for column in columns(file.read_text(encoding="utf-8")))
    expected = Counter(reviewed)
    return [f"{label}: {' '.join(key)}" for label, difference in (
        ("unreviewed", found - expected), ("stale", expected - found)
    ) for key in sorted(difference.elements())]


class MigrationColumns(unittest.TestCase):
    def test_repository(self):
        findings = problems(MIGRATIONS)
        self.assertFalse(findings, "\n".join(findings))

    def test_planted_columns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            migration = root / "9000_fixture.sql"
            migration.write_text("""
                CREATE TABLE IF NOT EXISTS public.fixture (
                    id int CHECK(id IN (1,2)), "ExamplePassword" text,
                    note text DEFAULT 'token);', CONSTRAINT password_check CHECK(id > 0)
                );
                ALTER TABLE ONLY public.fixture ALTER id SET DEFAULT 1,
                    ADD /* column */ COLUMN IF NOT EXISTS example_token_ref text;
                ALTER TABLE public.fixture RENAME note TO upstream_credential;
                DO $body$ BEGIN
                    ALTER TABLE public.fixture ADD signing_secret text;
                END $body$;
            """)
            self.assertEqual(problems(root, ()), [
                'unreviewed: 9000_fixture.sql public.fixture "ExamplePassword" text',
                'unreviewed: 9000_fixture.sql public.fixture example_token_ref text',
                'unreviewed: 9000_fixture.sql public.fixture signing_secret text',
                'unreviewed: 9000_fixture.sql public.fixture upstream_credential (rename)',
            ])
            migration.write_text("CREATE TABLE public.fixture (note text DEFAULT 'password');")
            self.assertEqual(problems(root, ()), [])
            stale = [(migration.name, "public.fixture", "example_token_ref", "text")]
            self.assertEqual(problems(root, stale), [
                "stale: 9000_fixture.sql public.fixture example_token_ref text",
            ])


    def fixture_findings(self, sql):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "9000_fixture.sql").write_text(sql, encoding="utf-8")
            return problems(root, ())

    def test_sensitive_name_vocabulary(self):
        for name in ("passwd", "pwd", "api_key", "private_key", "bearer", "jwt", "passphrase"):
            with self.subTest(name=name):
                sql = f"CREATE TABLE sample (id int, demo_{name} text)"
                self.assertEqual(self.fixture_findings(sql), [
                    f"unreviewed: 9000_fixture.sql sample demo_{name} text",
                ])

    def test_foreign_table_columns(self):
        sql = """
            CREATE FOREIGN TABLE sample (id int, sample_password text) SERVER fixture;
            ALTER FOREIGN TABLE sample ADD sample_token text;
        """
        self.assertEqual(self.fixture_findings(sql), [
            "unreviewed: 9000_fixture.sql sample sample_password text",
            "unreviewed: 9000_fixture.sql sample sample_token text",
        ])

    def test_single_quoted_body(self):
        sql = """
            DO 'BEGIN ALTER TABLE sample ADD "DemoSecret" text; END';
            CREATE FUNCTION f() RETURNS void LANGUAGE sql AS
                'SELECT ''ALTER TABLE sample ADD bogus_secret text''; ALTER TABLE sample ADD demo_token text;';
        """
        self.assertEqual(self.fixture_findings(sql), [
            'unreviewed: 9000_fixture.sql sample "DemoSecret" text',
            "unreviewed: 9000_fixture.sql sample demo_token text",
        ])

    def test_quoted_language_names_preserve_case(self):
        for language, expected in (
            ("$lang$plpgsql$lang$", [("x", "api_secret", "text")]),
            ("'SQL'", []),
            ("E'SQL'", []),
        ):
            with self.subTest(language=language):
                sql = f"DO LANGUAGE {language} 'BEGIN ALTER TABLE x ADD api_secret text; END';"
                self.assertEqual(list(columns(sql)), expected)

    def test_concatenated_body_is_left_to_review(self):
        for routine in (
            "DO LANGUAGE plpgsql",
            "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS",
            "CREATE PROCEDURE p() LANGUAGE plpgsql AS",
        ):
            with self.subTest(routine=routine):
                sql = f"""{routine} 'BEGIN /* part one'
                    'part two */ NULL; END';
                    ALTER TABLE sample ADD demo_secret text;"""
                self.assertEqual(self.fixture_findings(sql), [
                    "unreviewed: 9000_fixture.sql sample demo_secret text",
                ])

    def test_explicit_clauses_preserve_names_and_body_language(self):
        sql = """
            CREATE TABLE if (é_password text);
            ALTER TABLE if ADD COLUMN new_token text;
            DO LANGUAGE plpgsql $code$ BEGIN ALTER TABLE if ADD inner_secret text; END $code$;
            CREATE FUNCTION f() RETURNS void AS $$ BEGIN
                ALTER TABLE if ADD inner_password text; END $$ LANGUAGE plpgsql;
            CREATE PROCEDURE p() LANGUAGE SQL SET search_path TO language
                AS $$ ALTER TABLE ordinary ADD procedure_token text; $$;
            CREATE FUNCTION h() RETURNS void LANGUAGE E'plpgsql' SET app.language TO 'en'
                AS $$ BEGIN DO $nested$ BEGIN ALTER TABLE ordinary ADD nested_token text;
                END $nested$; END $$;
            CREATE FUNCTION g() RETURNS void AS $$ # ALTER TABLE ordinary ADD bogus_password text;
            $$ LANGUAGE plpython3u;
        """
        self.assertCountEqual(columns(sql), [
            ("if", "é_password", "text"), ("if", "new_token", "text"),
            ("if", "inner_secret", "text"), ("if", "inner_password", "text"),
            ("ordinary", "procedure_token", "text"), ("ordinary", "nested_token", "text"),
        ])

    def test_exception_binds_table_and_first_type_token(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "9000_fixture.sql"
            expected = [(file.name, "original", "token_hash", "bytea")]
            for table, kind in [("renamed", "bytea"), ("original", "text")]:
                with self.subTest(table=table, kind=kind):
                    file.write_text(f"CREATE TABLE {table} (token_hash {kind})")
                    self.assertEqual(problems(root, expected), [
                        f"unreviewed: {file.name} {table} token_hash {kind}",
                        f"stale: {file.name} original token_hash bytea",
                    ])


if __name__ == "__main__":
    unittest.main()
