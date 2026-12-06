from correlis_store.config import explain_database_connection_error

URL = "postgresql+psycopg://correlis:s3cret-pw@localhost:5432/correlis"


def test_rejected_password_explains_port_conflict_without_leaking_secrets():
    error = Exception('FATAL:  password authentication failed for user "correlis"')
    text = explain_database_connection_error(URL, error)
    assert "Could not connect to PostgreSQL at localhost:5432 as correlis." in text
    assert "Another PostgreSQL" in text and "sudo ss -ltnp 'sport = :5432'" in text
    assert "CORRELIS_DB_PORT=55432" in text and "docker compose down -v" in text
    assert "s3cret-pw" not in text


def test_refused_and_remote_and_unknown_errors():
    refused = explain_database_connection_error(URL, Exception("Connection refused"))
    assert "make local-db" in refused
    remote = explain_database_connection_error(
        "postgresql+psycopg://u:pw@db.example.com:6543/c",
        Exception('password authentication failed for user "u"'),
    )
    assert "db.example.com:6543" in remote and "CORRELIS_DATABASE_URL" in remote
    assert "Another PostgreSQL" not in remote and "pw@" not in remote
    other = explain_database_connection_error(URL, Exception("SSL error: something odd\nmore"))
    assert other.endswith("The error was: SSL error: something odd")
    assert explain_database_connection_error("not a url", Exception("x")).startswith(
        "Could not connect to PostgreSQL at the configured server"
    )
