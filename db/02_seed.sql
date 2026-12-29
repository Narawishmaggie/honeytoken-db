-- Made-up data: example.com addresses and 000- phone numbers belong to nobody.
INSERT INTO customers (full_name, email, phone, created_at)
SELECT f || ' ' || l,
       lower(f) || '.' || lower(l) || n || '@example.com',
       '000-000-' || lpad(n::text, 4, '0'),
       timestamptz '2026-01-01 09:00+07' + n * interval '1 day'
FROM (
    SELECT n,
           (ARRAY['Anan','Busaba','Chai','Dao','Ekachai','Fah','Kanya','Lek','Malee','Niran'])[1 + n % 10] AS f,
           (ARRAY['Srisuk','Thongdee','Wongsa','Jaidee','Boonmee','Rattana','Saelim'])[1 + n % 7] AS l
    FROM generate_series(1, 200) AS n
) AS s
ORDER BY n;

INSERT INTO products (name, price) VALUES
    ('USB cable', 120), ('Keyboard', 890), ('Mouse', 450), ('Webcam', 1290),
    ('Headset', 990), ('Monitor stand', 650), ('Laptop sleeve', 390), ('Power bank', 790);

INSERT INTO orders (customer_id, product_id, quantity, ordered_at)
SELECT 1 + (n * 37) % 200,
       1 + (n * 5) % 8,
       1 + n % 3,
       timestamptz '2026-08-01 10:00+07' + n * interval '6 hours'
FROM generate_series(1, 500) AS n;
