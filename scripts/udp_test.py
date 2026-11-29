# udp_test.py PORT [ADDRESS [SOURCE_PORT [exits|execs]]]: sends a datagram to
# a local address (127.0.0.1 by default) and tells whether it arrived. With
# exits or execs, another process sends it, and exits or runs another
# program right after.
import socket, subprocess, sys
port = int(sys.argv[1])
dst = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
sport = int(sys.argv[3]) if len(sys.argv) > 3 else 0
then = sys.argv[4] if len(sys.argv) > 4 else ""
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind((dst, port)); srv.settimeout(1.5)
if then:
    after = {"exits": "os._exit(0)", "execs": "os.execv('/bin/true', ['true'])"}[then]
    send = (f"import os, socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
            f"s.bind(({dst!r}, {sport})); s.sendto(b'hello', ({dst!r}, {port})); {after}")
    subprocess.run([sys.executable, "-I", "-c", send], check=True)
else:
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if sport:
        cli.bind((dst, sport))
    cli.sendto(b"hello", (dst, port))
what = f"port {port}" if dst == "127.0.0.1" else f"{dst} port {port}"
if sport:
    what += f" from port {sport}"
if then:
    what += f" (the sender {then} at once)"
try:
    srv.recv(100); print(f"{what}: DELIVERED")
except socket.timeout:
    print(f"{what}: BLOCKED")
