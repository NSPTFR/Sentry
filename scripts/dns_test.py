# dns_test.py NAME ADDRESS [--server IP] [--ask IP] [--client IP] [--client-port N] [--unsolicited]
# A resolver on SERVER port 53 that answers "NAME is at ADDRESS", and a client
# (on 127.0.0.1, or CLIENT: 0.0.0.0 for the address the kernel picks) that
# asks it, through ASK (the address the query is sent to, SERVER by default:
# another one is redirected to SERVER by the caller). Tells whether the
# answer arrived; the daemon may learn the name from it. On 127.0.0.53, as
# systemd-resolved's stub, the resolver ignores the queries from other
# addresses than 127.0.0.0/8.
# SERVER is by default the first IPv4 nameserver of /etc/resolv.conf: the
# system's resolver, whose answers the daemon believes. With --unsolicited,
# the resolver sends its answer to the client, which asked nothing.
import argparse, socket, struct, threading

args = argparse.ArgumentParser()
args.add_argument("name")
args.add_argument("addr")
args.add_argument("--server")
args.add_argument("--ask")
args.add_argument("--client", default="127.0.0.1")
args.add_argument("--client-port", type=int, default=0)
args.add_argument("--unsolicited", action="store_true")
a = args.parse_args()


def system_resolver():
    for line in open("/etc/resolv.conf"):
        words = line.split()
        if len(words) > 1 and words[0] == "nameserver" and words[1].count(".") == 3:
            return words[1]
    raise SystemExit("no IPv4 nameserver in /etc/resolv.conf")


server = a.server or system_resolver()
ask = a.ask or server
qname = b"".join(bytes([len(label)]) + label.encode() for label in a.name.split(".")) + b"\0"
query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)


def answer(query):
    # same id, "response, recursion available", 1 question, 1 answer
    header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    # the name (a pointer to the question's), A, IN, ttl 60, 4 bytes
    record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(a.addr)
    return header + query[12:] + record


srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind((server, 53))
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cli.bind((a.client, a.client_port))
cli.settimeout(2)
if a.unsolicited:
    srv.sendto(answer(query), cli.getsockname())
else:
    def serve():
        while True:
            q, peer = srv.recvfrom(512)
            if server != "127.0.0.53" or peer[0].startswith("127."):
                srv.sendto(answer(q), peer)
                return
    threading.Thread(target=serve, daemon=True).start()
    cli.sendto(query, (ask, 53))

what = f"dns answer for {a.name}"
if a.server:
    what += f" from {server}"
if a.ask:
    what += f" (asked {ask})"
if a.client == "0.0.0.0":
    what += " from this host's address"
elif a.client != "127.0.0.1":
    what += f" from {a.client}"
if a.client_port:
    what += f" to port {a.client_port}"
if a.unsolicited:
    what += " (unsolicited)"
try:
    reply, _ = cli.recvfrom(512)
    ok = reply[:2] == b"\x12\x34" and reply.endswith(socket.inet_aton(a.addr))
    print(f"{what}: {'DELIVERED' if ok else 'GARBLED'}")
except socket.timeout:
    print(f"{what}: BLOCKED")
