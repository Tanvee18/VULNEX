import vulnex_core.control as control
from vulnex_core.db import init, tx, read
from datetime import datetime
# 1. Engage
control.engage_kill_switch(reason='T1 test', engaged_by='admin1')
print('Kill switch engaged')

# 2. Verify DB state
with read() as c:
    row = c.execute("SELECT engaged FROM kill_switch WHERE id=1").fetchone()
    print(f'DB state: {bool(row and row['engaged'])}')

# 3. Simulate restart/load state
control.load_kill_switch_state()
print('Kill switch state loaded post-engage')

# 4. Verify process state
print(f'Process state: {control.is_engaged()}')

# 5. Disengage
control.disengage_kill_switch(reason='T1 test', engaged_by='admin1')
print('Kill switch disengaged')

# 6. Verify DB state after disengage
with read() as c:
    row = c.execute("SELECT engaged, engaged_by, reason FROM kill_switch WHERE id=1").fetchone()
    print(f'DB state: {bool(row and row['engaged'])}')
    print(f'Audit log entry: {row['engaged_by']}, {row['reason']}')

# 7. Simulate restart/load state
control.load_kill_switch_state()
print('Kill switch state loaded post-disengage')

# 8. Verify process state
print(f'Process state: {control.is_engaged()}')
