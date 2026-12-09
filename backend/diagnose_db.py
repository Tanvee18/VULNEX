import sys
sys.path.insert(0, str(__file__).replace('diagnose_db.py', ''))

import sqlite3
import vulnex_core.db as db
import vulnex_core.config as config

def main():
    print(f'--- DB Diagnostics for {config.DEFAULT_DB} ---')
    db.init()

    with db.read() as conn:
        cursor = conn.cursor()

        # 1. Table existence
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        users_table_exists = cursor.fetchone() is not None
        print(f'Users table exists: {users_table_exists}')

        # 2. User count
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]
        print(f'Total registered users: {user_count}')

        # 3. User details
        cursor.execute("SELECT username, role, token_version FROM users")
        users = cursor.fetchall()
        print(f'Usernames and Roles: {[f'{u["username"]}: {u["role"]}' for u in users]}')

        # 4. Admin check
        admin_user = next((u for u in users if u['role'] == 'admin'), None)
        admin_exists = admin_user is not None
        print(f'Administrator exists: {admin_exists}')
        if admin_user:
            print(f'Admin details: Username={admin_user["username"]}, Token Version={admin_user["token_version"]}')

        # 5. Schema check
        cursor.execute("PRAGMA table_info(users)")
        columns = [row['name'] for row in cursor.fetchall()]
        print(f'User columns: {columns}')

if __name__ == '__main__':
    main()
