import vulnex_core.db as db
from vulnex_core import security
from vulnex_core import control
from datetime import datetime
db.init()
with db.tx() as c:
    c.execute("INSERT OR IGNORE INTO users(username,pw_hash,role,created_at) VALUES (?,?,?,datetime('now'))", ('testuser', security.hash_password('testpass'), 'user'))
print('DB Init & User Setup Complete')
