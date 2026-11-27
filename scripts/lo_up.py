# lo_up.py [ADDRESS ...]: brings lo up, and gives it the IPv4 addresses
# passed as arguments (as "ip link set lo up; ip addr add ADDRESS/32 dev lo").
import fcntl, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = struct.pack('16sH14s', b'lo', 0, b'')
flags = struct.unpack('16sH14s', fcntl.ioctl(s, 0x8913, ifr))[1]
fcntl.ioctl(s, 0x8914, struct.pack('16sH14s', b'lo', flags | 1, b''))
def sockaddr(addr):
    return struct.pack('H2s4s8s', socket.AF_INET, b'', socket.inet_aton(addr), b'')
for n, addr in enumerate(sys.argv[1:]):
    alias = b'lo:%d' % n
    fcntl.ioctl(s, 0x8916, struct.pack('16s16s', alias, sockaddr(addr)))               # SIOCSIFADDR
    fcntl.ioctl(s, 0x891c, struct.pack('16s16s', alias, sockaddr('255.255.255.255')))  # SIOCSIFNETMASK
