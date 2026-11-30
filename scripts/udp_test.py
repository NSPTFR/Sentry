# udp_test.py PORT [ADDRESS [SOURCE_PORT [exits|execs|raw|dnsanswer|shared]]]: sends
# a datagram to a local address (127.0.0.1 by default; ::1 for IPv6) and
# tells whether it arrived. With exits or execs, another process sends it, and exits or runs
# another program right after. With raw, it is sent from a raw socket (root):
# no UDP socket, hence no process, is behind it. With dnsanswer, it looks like
# a DNS answer (QR bit set; from port 53, it is still a connection). With
# shared, its source port may be shared with another socket (SO_REUSEADDR).
import socket, struct, subprocess, sys
port = int(sys.argv[1])
dst = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
sport = int(sys.argv[3]) if len(sys.argv) > 3 else 0
then = sys.argv[4] if len(sys.argv) > 4 else ""
family = socket.AF_INET6 if ":" in dst else socket.AF_INET
srv = socket.socket(family, socket.SOCK_DGRAM); srv.bind((dst, port)); srv.settimeout(1.5)
payload = b"hello"
if then == "dnsanswer":
    # id, "response", no question nor record
    payload = struct.pack(">HHHHHH", 0x1111, 0x8180, 0, 0, 0, 0) + b"hello"
if then == "raw":
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
    # (checksum 0: none, for IPv4)
    raw.sendto(struct.pack("!HHHH", sport or 40999, port, 8 + 5, 0) + b"hello", (dst, 0))
elif then in ("exits", "execs"):
    after = {"exits": "os._exit(0)", "execs": "os.execv('/bin/true', ['true'])"}[then]
    send = (f"import os, socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
            f"s.bind(({dst!r}, {sport})); s.sendto(b'hello', ({dst!r}, {port})); {after}")
    subprocess.run([sys.executable, "-I", "-c", send], check=True)
else:
    cli = socket.socket(family, socket.SOCK_DGRAM)
    if then == "shared":
        cli.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if sport:
        cli.bind((dst, sport))
    cli.sendto(payload, (dst, port))
what = f"port {port}" if dst == "127.0.0.1" else f"{dst} port {port}"
if sport:
    what += f" from port {sport}"
if then == "raw":
    what += " (from a raw socket)"
elif then == "dnsanswer":
    what += " (looking like a DNS answer)"
elif then == "shared":
    what += " (a port another user's program holds)"
elif then:
    what += f" (the sender {then} at once)"
try:
    srv.recv(100); print(f"{what}: DELIVERED")
except socket.timeout:
    print(f"{what}: BLOCKED")
