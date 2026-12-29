-- Evidence store on Neon. The writer role can add rows but cannot read,
-- change or delete them, so a thief on the PC cannot erase the evidence.
\set ON_ERROR_STOP on
\getenv writer_password WRITER_PASSWORD

CREATE TABLE IF NOT EXISTS alerts (
    event_id    text PRIMARY KEY,
    logged_at   timestamptz NOT NULL,
    severity    text        NOT NULL,
    title       text        NOT NULL,
    db_user     text        NOT NULL,
    source      text        NOT NULL,
    program     text        NOT NULL,
    statement   text        NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);

SELECT CASE WHEN EXISTS (SELECT FROM pg_roles WHERE rolname = 'alert_writer')
            THEN format('ALTER ROLE alert_writer LOGIN PASSWORD %L', :'writer_password')
            ELSE format('CREATE ROLE alert_writer LOGIN PASSWORD %L', :'writer_password')
       END \gexec

GRANT USAGE ON SCHEMA public TO alert_writer;
REVOKE ALL ON alerts FROM alert_writer;
-- received_at is left out: the writer cannot fake the arrival time.
GRANT INSERT (event_id, logged_at, severity, title, db_user, source, program, statement)
    ON alerts TO alert_writer;
