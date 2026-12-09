import vulnex_core.db as db
from vulnex_core import auth
with db.read() as c:
    row = c.execute("SELECT failures, locked_until FROM login_throttle WHERE username='tanvee18' AND ip='unknown'").fetchone()
    if row:
        print(f'Throttle Status: Failures={row["failures"]}, Locked Until={row["locked_until"]}')
    else:
        print('No throttle entry found for this user/IP.')
