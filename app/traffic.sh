#!/bin/sh
# Plays the shop's normal users, so false alerts can be counted.
export PGHOST=db PGUSER=shop_app PGDATABASE=shop PGPASSWORD="$APP_DB_PASSWORD"

# Bait: an "old" config file that an intruder on this server would find.
umask 077
cat > "$HOME/old-backup.conf" <<EOF
DB_USER=legacy_admin
DB_PASS=$BAIT_LOGIN_PASSWORD
EOF

n=0
while true; do
    n=$((n + 1))
    customer=$((n * 37 % 200 + 1))
    case $((n % 5)) in
        0) sql="SELECT id, full_name FROM customers WHERE id = $customer" ;;
        1) sql="SELECT o.id, p.name, o.quantity FROM orders o JOIN products p ON p.id = o.product_id WHERE o.customer_id = $customer" ;;
        2) sql="SELECT name, price FROM products ORDER BY price" ;;
        3) sql="INSERT INTO orders (customer_id, product_id, quantity) VALUES ($customer, $((n % 8 + 1)), 1)" ;;
        4) sql="SELECT p.name, sum(o.quantity) FROM orders o JOIN products p ON p.id = o.product_id GROUP BY p.name" ;;
    esac
    psql -qAt -c "$sql" > /dev/null || echo "query failed: $sql"
    [ $((n % 50)) -eq 0 ] && echo "normal queries: $n"
    sleep 2
done
