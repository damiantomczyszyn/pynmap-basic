"""Jednorazowy pomiar: dlaczego w CI ginie odpowiedz udawanego hosta. Nagrywa oba konce kabla."""
import collections, os, re, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
sys.path.insert(0, "ci")
import nmap_diff as d
import impostor_host as ih


def sh(cmd):
    print(f"$ {cmd}", flush=True)
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    print((out.stdout + out.stderr)[-3500:], flush=True)


def opis(f):
    kind = f[12:14]
    if kind == b"\x08\x06":
        return "arp", f"ARP op{f[21]} {'.'.join(map(str, f[28:32]))}>{'.'.join(map(str, f[38:42]))} mac {f[:6].hex()}<{f[6:12].hex()}"
    if kind != b"\x08\x00":
        return None, kind.hex()
    p = f[14:]; src, dst = ".".join(map(str, p[12:16])), ".".join(map(str, p[16:20])); b = p[(p[0] & 15) * 4:]
    host = dst if dst.startswith("198.19.") or int(dst.split(".")[3]) > 9 else src
    if p[9] == 1:
        text = f"icmp {b[0]}/{b[1]}"
    elif p[9] == 6:
        text = f"tcp {int.from_bytes(b[:2],'big')}>{int.from_bytes(b[2:4],'big')} fl{b[13]:02x} seq{int.from_bytes(b[4:8],'big'):x} ack{int.from_bytes(b[8:12],'big'):x}"
    else:
        text = f"proto{p[9]}"
    return host, f"{src}>{dst} ttl{p[8]} id{int.from_bytes(p[4:6],'big')} {text}"


class Zapis(threading.Thread):
    def __init__(self, karta, ns=None):
        super().__init__(daemon=True)
        self.karta, self.ramki, self.koniec = karta, [], False
        code = ("import socket,sys,time,struct\n"
                "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.bind((sys.argv[1],0))\n"
                "s.setsockopt(socket.SOL_SOCKET,33,4*1024*1024)\n"
                "o=sys.stdout.buffer\n"
                "while 1:\n f,a=s.recvfrom(400); o.write(struct.pack('!dHB',time.time(),len(f),a[2])+f); o.flush()\n")
        cmd = [*(["ip", "netns", "exec", ns] if ns else []), sys.executable, "-I", "-c", code, karta]
        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE)

    def run(self):
        import struct
        while head := self.p.stdout.read(11):
            t, n, k = struct.unpack("!dHB", head)
            self.ramki.append((t, k, self.p.stdout.read(n)))


sh("uname -r; nproc; uptime; cat /proc/loadavg; free -m | head -2")
sh("iptables-save 2>/dev/null | head -60; nft list ruleset 2>/dev/null | head -80")
sh("sysctl -a 2>/dev/null | grep -E 'nf_conntrack_(max|count|buckets)|rp_filter|netdev_max_backlog|unres_qlen|gc_thresh|rmem_(default|max)|icmp_(ratelimit|msgs)' | head -40")
sh("systemctl is-active docker systemd-networkd NetworkManager networkd-dispatcher")
with tempfile.TemporaryDirectory() as tmp, d.lab(Path(tmp)):
    d.nmap_without_scripts(Path(tmp)); d.os_database(Path(tmp))
    sh("ip -br link | head -40; ip -br addr | grep 198")
    chosen = [s for s in d.SCENARIOS if s.what == "systems"]
    names = {}
    for net in ih.HERDS:
        line = subprocess.run(["ip", "-o", "route", "get", f"198.18.{net}.10"], capture_output=True, text=True).stdout
        names[net] = re.search(r"dev (\S+)", line)[1]
    print(names, flush=True)
    import concurrent.futures as cf
    for runda in range(int(sys.argv[1])):
        def jeden(s):
            net = next((n for n in ih.HERDS if f"198.18.{n}." in s.arguments), None)
            z = None
            if net:
                z = Zapis(names[net]); z.start(); time.sleep(0.5)
            pr, a, b = s.run(Path(tmp))
            if z:
                time.sleep(0.3); z.p.kill()
            return s, net, z, pr, a, b
        with cf.ThreadPoolExecutor(4) as pool:
            for s, net, z, pr, a, b in pool.map(jeden, chosen):
                print(f"runda {runda} {'ROZNICA' if pr else 'zgodne'} {s.name} {a:.1f} {b:.1f}", flush=True)
                hosts = sorted({m[0] for l in pr for m in [re.search(r"198\.\d+\.\d+\.\d+", l)] if m})
                for l in pr[:6]:
                    print("    ", l[:200])
                if z and hosts:
                    t0 = z.ramki[0][0]
                    for h in hosts[:2]:
                        print(f"   --- {h}: pierwsze pakiety (strona skanera), {len(z.ramki)} ramek")
                        n = 0
                        for t, k, f in z.ramki:
                            host, text = opis(f)
                            if host in (h, "arp") and n < 70:
                                n += 1
                                print(f"     {t - t0:8.4f} {'wych' if k == 4 else 'przy'} {text}")
    sh("ip -s neigh | grep '198.1[89]' | head -40; nstat -az 2>/dev/null | grep -iE 'drop|InErr|RPFilter|OutDisc|NoRoute' | grep -v ' 0 ' ; cat /proc/net/softnet_stat; conntrack -S 2>/dev/null; dmesg | tail -15")
