#!/usr/bin/env python3
"""
check.py — sprawdzanie propagacji rekordów NS domeny

Usage:
    ./check.py <domena>                 # pętla z odświeżaniem co 10 s
    ./check.py example.com -i 5         # odświeżanie co 5 s
    ./check.py example.com --once       # pojedynczy sprawdzian
    ./check.py example.com --expect ns1.example.com,ns2.example.com

Bez zależności zewnętrznych — czyste gniazda UDP (DNS).
"""

import argparse
import os
import random
import socket
import struct
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------------------------------------------------------------- resolvery

RESOLVERS = [
    ('Google',        '8.8.8.8'),
    ('Google 2',      '8.8.4.4'),
    ('Cloudflare',    '1.1.1.1'),
    ('Cloudflare 2',  '1.0.0.1'),
    ('Quad9',         '9.9.9.9'),
    ('OpenDNS',       '208.67.222.222'),
    ('Level3',        '4.2.2.2'),
    ('AdGuard',       '94.140.14.14'),
    ('CleanBrowsing', '185.228.168.9'),
    ('AltDNS',        '76.76.19.19'),
    ('HurricaneEl',   '74.82.42.42'),
    ('Yandex',        '77.88.8.8'),
    ('Neustar',       '156.154.70.1'),
    ('AliDNS',        '223.5.5.5'),
    ('DNSPod',        '119.29.29.29'),
    ('114DNS',        '114.114.114.114'),
    ('Orange PL',     '194.204.159.1'),
    ('Orange PL 2',   '194.204.152.34'),
]

# ---------------------------------------------------------------- kolory

GREEN  = '\033[32m'
YELLOW = '\033[33m'
RED    = '\033[31m'
CYAN   = '\033[36m'
DIM    = '\033[2m'
BOLD   = '\033[1m'
RST    = '\033[0m'

use_color = sys.stdout.isatty()
def c(text, color):
    return f'{color}{text}{RST}' if use_color else str(text)

# ---------------------------------------------------------------- DNS (surowe UDP)

def enc_name(domain):
    out = b''
    for label in domain.rstrip('.').split('.'):
        b = label.encode('idna') if any(ord(ch) > 127 for ch in label) else label.encode('ascii')
        if not 0 < len(b) < 64:
            raise ValueError(f'zła etykieta: {label!r}')
        out += bytes([len(b)]) + b
    return out + b'\x00'

def build_query(domain):
    qid = random.randint(0, 65535)
    header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)  # RD=1, QDCOUNT=1
    return qid, header + enc_name(domain) + struct.pack('>HH', 2, 1)  # QTYPE=NS, QCLASS=IN

def read_name(data, off):
    """Odczytuje nazwę z obsługą kompresji. Zwraca (nazwa, offset za nazwą)."""
    labels, jumped, end, seen = [], False, None, set()
    while True:
        if off in seen or off >= len(data):
            raise ValueError('uszkodzona odpowiedź DNS')
        seen.add(off)
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError('uszkodzony wskaźnik')
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
                jumped = True
            off = ptr
        else:
            raw = data[off + 1:off + 1 + length]
            try:
                labels.append(raw.decode('idna'))
            except (UnicodeDecodeError, ValueError):
                labels.append(raw.decode('ascii', 'replace'))
            off += 1 + length
    if end is None:
        end = off
    return '.'.join(labels), end

RCODE_TXT = {1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}

def query_ns(ip, domain, timeout):
    """Zwraca (status, krotka_NS, ttl)."""
    qid, pkt = build_query(domain)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 53))
        data = b''
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            data, _ = sock.recvfrom(4096)
            rid = struct.unpack('>H', data[:2])[0]
            if rid == qid:
                break
        else:
            return 'TIMEOUT', None, None
        _, flags, qd, an, _ns, _ar = struct.unpack('>HHHHHH', data[:12])
        rcode = flags & 0x0F
        if rcode != 0:
            return RCODE_TXT.get(rcode, f'RCODE{rcode}'), None, None
        off = 12
        # pomiń sekcję pytania
        _, off = read_name(data, off)
        off += 4
        servers, ttl = [], None
        for _ in range(an):
            _, off = read_name(data, off)
            rtype, _rclass, rttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
            off += 10
            rdata_off = off
            off += rdlen
            if rtype == 2:  # NS
                name, _ = read_name(data, rdata_off)
                servers.append(name.lower().rstrip('.'))
                if ttl is None or rttl < ttl:
                    ttl = rttl
        if not servers:
            return 'NO_NS', None, None
        return 'OK', tuple(sorted(servers)), ttl
    except socket.timeout:
        return 'TIMEOUT', None, None
    except (OSError, ValueError, struct.error) as exc:
        return f'ERR', None, str(exc)
    finally:
        sock.close()

# ---------------------------------------------------------------- logika

def check_once(domain, timeout):
    results = []
    with ThreadPoolExecutor(max_workers=len(RESOLVERS)) as pool:
        futures = {
            pool.submit(query_ns, ip, domain, timeout): (name, ip)
            for name, ip in RESOLVERS
        }
        for fut in as_completed(futures):
            name, ip = futures[fut]
            status, ns_set, extra = fut.result()
            results.append({'name': name, 'ip': ip,
                            'status': status, 'ns': ns_set, 'extra': extra})
    results.sort(key=lambda r: (r['name'], r['ip']))
    return results

def print_report(domain, results, expected, refresh_no):
    answered_ok = [r for r in results if r['status'] == 'OK']
    errors      = [r for r in results if r['status'] != 'OK']

    print(c(f' NS propagation check — {domain}', BOLD))
    print(c(f' odświeżenie #{refresh_no} | {time.strftime("%Y-%m-%d %H:%M:%S")} | '
            f'responderów: {len(RESOLVERS)}', DIM))
    print()

    # tabela
    hdr = f' {"RESOLVER":<15} {"IP":<16} {"STATUS":<9} {"TTL":>6}  NAMESERVERS'
    print(c(hdr, CYAN))
    print(c('-' * 100, DIM))
    for r in results:
        status = r['status']
        if status == 'OK':
            ns_txt = ', '.join(r['ns'])
            if expected is not None and r['ns'] != expected:
                color, mark = CYAN, ' *'
            else:
                color, mark = GREEN, ''
        else:
            color, ns_txt = RED, (r['extra'] or '')
            mark = ''
        ttl = f"{r['extra'] // 60}m" if (status == 'OK' and isinstance(r['extra'], int) and r['extra'] >= 60) \
              else (str(r['extra']) if status == 'OK' and isinstance(r['extra'], int) else '—')
        print(f' {r["name"]:<15} {r["ip"]:<16} {c(f"{status:<9}", color)} {ttl:>6}  '
              f'{c(ns_txt, color)}{c(mark, CYAN)}')
    print()

    # podsumowanie
    if answered_ok:
        counts = Counter(r['ns'] for r in answered_ok)
        dominant, dom_n = counts.most_common(1)[0]
        pct = 100 * dom_n / len(answered_ok)
        print(f' Odpowiedzi poprawne : {c(f"{len(answered_ok)}/{len(RESOLVERS)}", BOLD)}')
        print(f' Błędy / brak        : {c(len(errors), RED if errors else GREEN)}')
        print(f' Unikalne zestawy NS : {len(counts)}')
        print(f' Propagacja          : {c(f"{pct:.0f}%", GREEN if pct == 100 else YELLOW)} '
              f'{c(f"({dom_n}/{len(answered_ok)} resolverów widzi ten sam zestaw)", DIM)}')
        for ns_set, n in counts.most_common():
            mark = '  <-- dominujący' if ns_set == dominant else ''
            print(c(f'   [{n:>2}x] ', CYAN) + ', '.join(ns_set) + c(mark, DIM))
        if expected is not None:
            good = sum(1 for r in answered_ok if r['ns'] == expected)
            color = GREEN if good == len(answered_ok) else YELLOW
            print(f' Oczekiwane NS       : {", ".join(expected)}')
            print(f' Zgodnych            : {c(f"{good}/{len(answered_ok)}", color)}')
    else:
        print(c(' Żaden resolver nie zwrócił rekordów NS.', RED))
    print()

def countdown(interval):
    for left in range(interval, 0, -1):
        print(f'\r{c(f"Następne odświeżenie za {left}s... (Ctrl+C = koniec)", DIM)}', end='', flush=True)
        time.sleep(1)
    print('\r' + ' ' * 60 + '\r', end='', flush=True)

# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(
        prog='check.py',
        description='Sprawdzanie bieżącej propagacji nameserverów (NS) domeny.',
        epilog='Przykłady:\n  %(prog)s example.com\n  %(prog)s example.com -i 30\n  '
               '%(prog)s example.com --expect ns1.example.com,ns2.example.com',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('domena', help='domena do sprawdzenia, np. example.com')
    ap.add_argument('-i', '--interval', type=int, default=10, metavar='SEK',
                    help='odświeżanie co N sekund (domyślnie 10)')
    ap.add_argument('--once', action='store_true', help='jednorazowe sprawdzenie, bez pętli')
    ap.add_argument('--timeout', type=float, default=2.0, metavar='SEK',
                    help='timeout pojedynczego zapytania DNS (domyślnie 2)')
    ap.add_argument('--expect', metavar='NS1,NS2,...',
                    help='oczekiwany zestaw NS do porównania')
    args = ap.parse_args()

    domain = args.domena.lower().rstrip('.')
    if not domain or '.' not in domain:
        ap.error('podaj poprawną domenę, np. example.com')

    expected = None
    if args.expect:
        expected = tuple(sorted(n.strip().lower().rstrip('.')
                                for n in args.expect.split(',') if n.strip()))

    try:
        refresh_no = 0
        while True:
            if use_color and refresh_no > 0:
                print('\033[2J', end='')          # wyczyść ekran
            print('\033[H', end='') if use_color else None
            refresh_no += 1
            results = check_once(domain, args.timeout)
            print_report(domain, results, expected, refresh_no)
            if args.once:
                break
            countdown(max(1, args.interval))
    except KeyboardInterrupt:
        print(c('\nPrzerwano.', DIM))
        sys.exit(0)

if __name__ == '__main__':
    main()
