-- The app logs in as shop_app, never as the postgres superuser.
-- The password comes from the APP_DB_PASSWORD environment variable (.env).
\set ON_ERROR_STOP on
\getenv app_password APP_DB_PASSWORD
CREATE ROLE shop_app LOGIN PASSWORD :'app_password';

REVOKE ALL ON DATABASE shop FROM PUBLIC;
GRANT CONNECT ON DATABASE shop TO shop_app;
GRANT USAGE ON SCHEMA public TO shop_app;

-- Only what a shop needs: no DELETE, no TRUNCATE, no DROP.
GRANT SELECT, INSERT, UPDATE ON customers, orders TO shop_app;
GRANT SELECT ON products TO shop_app;
