import vulnex_core.db as db
from vulnex_core import auth
# Simulate a failed login attempt for 'tanvee18' using 'wrongpass'
auth._record_throttle('tanvee18', 'unknown', ok=False)
# Check if the entry was created
with db.read() as c:
    row = c.execute("SELECT * FROM login_throttle WHERE username='tanvee18' AND ip='unknown'").fetchone()
    print(f'Throttle record exists: {bool(row)}')
    if row:
        print(f'Record details: {row}')
