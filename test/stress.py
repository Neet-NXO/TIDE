"""Everything that is unusual in the life of a connection, on a lossy loopback."""
import ctypes, os, random, socket, struct, sys, threading, time

rounds, seed = int(sys.argv[1]), int(sys.argv[2])
random.seed(seed)
libc = ctypes.CDLL(None, use_errno=True)
CC = socket.TCP_CONGESTION
stats = {}


def count(what):
    stats[what] = stats.get(what, 0) + 1


def drain(c, slow):
    try:
        while True:
            d = c.recv(4096 if slow else 1 << 18)
            if not d:
                break
            if slow:
                time.sleep(0.002)
    except OSError:
        count("reset")
    c.close()


def server(fam, addr, port):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 200000)
    s.setsockopt(socket.IPPROTO_TCP, CC, b"tide")
    s.bind((addr, port))
    s.listen(100)
    while True:
        c, _ = s.accept()
        threading.Thread(target=drain, args=(c, random.random() < 0.3), daemon=True).start()


def client(fam, addr, port):
    s = socket.socket(fam)
    s.settimeout(20)
    s.setsockopt(socket.IPPROTO_TCP, CC, b"tide")
    try:
        s.connect((addr, port))
        for _ in range(random.randint(1, 6)):
            what = random.choice("dddwcuxsn")
            if what == "d":
                s.sendall(bytes(random.randint(1, 400000)))
            elif what == "w":
                time.sleep(random.random() * 0.2)
            elif what == "c":  # to another algorithm, or to a new flow of ours
                s.setsockopt(socket.IPPROTO_TCP, CC, random.choice([b"cubic", b"tide"]))
                count("switch")
            elif what == "u":  # back to a socket without a connection, and again
                sa = struct.pack("=H14x", socket.AF_UNSPEC)
                if libc.connect(s.fileno(), sa, len(sa)) == 0:
                    count("disconnect")
                    s.connect((addr, port))
            elif what == "x":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                count("abort")
                break
            elif what == "s":
                s.shutdown(socket.SHUT_WR)
                count("shutdown")
                break
            elif what == "n":
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for _ in range(50):
                    s.sendall(b"x" * random.randint(1, 3000))
        count("done")
    except OSError as e:
        count(str(e))
    s.close()


for fam, addr, port in ((socket.AF_INET, "127.0.0.1", 5000), (socket.AF_INET6, "::1", 5001)):
    threading.Thread(target=server, args=(fam, addr, port), daemon=True).start()
time.sleep(0.2)
for _ in range(rounds):
    ts = [threading.Thread(target=client, args=random.choice(
        [(socket.AF_INET, "127.0.0.1", 5000), (socket.AF_INET6, "::1", 5001)])) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
print("stress:", stats, flush=True)
os._exit(0)
