import vulnex_core.db as db
from datetime import datetime
with db.read() as c:
    row = c.execute("SELECT username, pw_hash, role, created_at FROM users WHERE role='admin'").fetchone()
    if row:
        print(f'Admin User: {row["username"]}, Hash: {row["pw_hash"]}, Role: {row["role"]}, Created: {row["created_at"]}')
    else:
        print('No admin user found in the database.')
