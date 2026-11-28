# dns_test.py NAME ADDRESS: a resolver on 127.0.0.1:53 that answers
# "NAME is at ADDRESS", and a client that asks it. Tells whether the answer
# arrived (it is queued to the daemon, which learns the name from it).
import socket, struct, sys, threading
name, addr = sys.argv[1], sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.1", 53))
def serve():
    query, peer = srv.recvfrom(512)
    # same id, "response, recursion available", 1 question, 1 answer
    header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    # the name (a pointer to the question's), A, IN, ttl 60, 4 bytes
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(addr)
    srv.sendto(header + query[12:] + answer, peer)
threading.Thread(target=serve, daemon=True).start()
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cli.settimeout(2)
qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
cli.sendto(struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1), ("127.0.0.1", 53))
try:
    reply, _ = cli.recvfrom(512)
    ok = reply[:2] == b"\x12\x34" and reply.endswith(socket.inet_aton(addr))
    print(f"dns answer for {name}: {'DELIVERED' if ok else 'GARBLED'}")
except socket.timeout:
    print(f"dns answer for {name}: BLOCKED")
