# udp_test.py PORT [ADDRESS [SOURCE_PORT]]: sends a datagram to a local
# address (127.0.0.1 by default) and tells whether it arrived.
import socket, sys
port = int(sys.argv[1])
dst = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
sport = int(sys.argv[3]) if len(sys.argv) > 3 else 0
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind((dst, port)); srv.settimeout(1.5)
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if sport:
    cli.bind((dst, sport))
cli.sendto(b"hello", (dst, port))
what = f"port {port}" if dst == "127.0.0.1" else f"{dst} port {port}"
if sport:
    what += f" from port {sport}"
try:
    srv.recv(100); print(f"{what}: DELIVERED")
except socket.timeout:
    print(f"{what}: BLOCKED")
