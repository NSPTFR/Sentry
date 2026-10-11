import socket, sys, time
port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.1", port)); srv.settimeout(1.5)
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cli.sendto(b"hello", ("127.0.0.1", port))
try:
    srv.recv(100); print(f"port {port}: DELIVERED")
except socket.timeout:
    print(f"port {port}: BLOCKED")
