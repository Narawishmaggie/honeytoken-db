-- Bait: nothing in the shop uses these objects, so any access is suspicious.
\set ON_ERROR_STOP on
\getenv bait_password BAIT_LOGIN_PASSWORD
CREATE EXTENSION IF NOT EXISTS pgaudit;

-- 1) Decoy table. Card numbers fail the Luhn check, so none can be a real card.
CREATE TABLE customer_cards_backup (
    customer_id integer NOT NULL,
    card_holder text    NOT NULL,
    card_number text    NOT NULL,
    expires     text    NOT NULL
);

INSERT INTO customer_cards_backup
SELECT c.id, upper(c.full_name),
       p.digits || ((10 - luhn.total % 10) % 10 + 1) % 10,
       lpad((1 + c.id % 12)::text, 2, '0') || '/' || (28 + c.id % 4)
FROM customers AS c
CROSS JOIN LATERAL (
    SELECT '400000' || lpad((c.id * 48271 % 1000000000)::text, 9, '0') AS digits
) AS p
CROSS JOIN LATERAL (
    SELECT sum(CASE WHEN i % 2 = 0 THEN d
                    WHEN d * 2 > 9 THEN d * 2 - 9
                    ELSE d * 2 END) AS total
    FROM (SELECT i, substr(p.digits, i, 1)::integer AS d
          FROM generate_series(1, 15) AS i) AS x
) AS luhn
WHERE c.id <= 50;

-- A thief holding the stolen app login must be able to read the bait.
GRANT SELECT ON customer_cards_backup TO shop_app;

-- pgAudit logs whatever this role may do (pgaudit.role in compose.yaml).
-- Its name is neutral on purpose: thieves can list role names.
CREATE ROLE audit_scope NOLOGIN;
GRANT SELECT, INSERT, UPDATE, DELETE ON customer_cards_backup TO audit_scope;

-- 2) Decoy login. The password works but the role may not log in,
--    so using it gives a thief nothing and leaves a log entry.
CREATE ROLE legacy_admin NOLOGIN PASSWORD :'bait_password';

-- 3) Decoy customers. Finding one of these emails in a leaked file proves
--    that the file came from this database.
INSERT INTO customers (full_name, email, phone, created_at) VALUES
    ('Kanya Wongsa',   'kanya.wongsa7q4x@example.com',   '000-000-0201', '2026-02-11 09:00+07'),
    ('Ekachai Saelim', 'ekachai.saelim2m9d@example.com', '000-000-0202', '2026-03-19 09:00+07'),
    ('Dao Rattana',    'dao.rattana8k3v@example.com',    '000-000-0203', '2026-04-27 09:00+07'),
    ('Niran Boonmee',  'niran.boonmee5t6h@example.com',  '000-000-0204', '2026-05-30 09:00+07'),
    ('Fah Srisuk',     'fah.srisuk9w2p@example.com',     '000-000-0205', '2026-07-08 09:00+07');

-- Without this, pg_dump of the whole database stops at a sequence before it
-- reaches the bait, and leaves no log. shop_app can already read every table,
-- so sequence values give a thief nothing new.
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO shop_app;
