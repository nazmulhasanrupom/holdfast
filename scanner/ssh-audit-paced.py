# Runs ssh-audit with its connections spaced out: it has no setting for that, and it connects several
# times in one audit (host keys, group sizes). Argument 1 is the most connections a second.
import sys
import time

sys.path.insert(0, '/opt/ssh-audit/src')
from ssh_audit import ssh_audit, ssh_socket  # noqa: E402

gap = 1 / float(sys.argv.pop(1))
last = 0.0
connect = ssh_socket.SSH_Socket.connect


def paced(self):
    global last
    time.sleep(max(0.0, last + gap - time.monotonic()))
    last = time.monotonic()
    return connect(self)


ssh_socket.SSH_Socket.connect = paced
sys.exit(ssh_audit.main())
