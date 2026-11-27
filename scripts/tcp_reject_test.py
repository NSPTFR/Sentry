# Two connections from the same local port to the same remote port, of two
# addresses: the one to 127.0.0.2 is allowed, the one to 127.0.0.3 is
# rejected by a rule. Rejecting the second must not close the first.
import socket, sys, time
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 9000)); srv.listen(5)
def fail(why):
    print("reject: FAILED,", why); sys.exit()
def client(dst):
    c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    c.bind(("127.0.0.1", 40000)); c.settimeout(3); c.connect((dst, 9000)); return c
try:
    allowed = client("127.0.0.2"); peer, _ = srv.accept(); peer.settimeout(2)
    allowed.send(b"x"); peer.recv(1)
except OSError as e:
    fail(f"the allowed connection could not be made: {e!r}")
try:
    client("127.0.0.3")
except OSError:
    pass
else:
    fail("the connection to reject was made")
time.sleep(0.5)
try:
    allowed.send(b"y"); peer.recv(1)
    print("reject: OK, the other connection is still open")
except OSError as e:
    fail(f"the allowed connection was closed too: {e!r}")
