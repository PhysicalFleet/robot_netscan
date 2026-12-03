# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""Listen for (and optionally prompt) DDS participant announcements on every domain."""

import os
import selectors
import socket
import time

from . import rtps
from .netinfo import interfaces

try:
    import resource
except ImportError:  # Windows
    resource = None


class Participant(dict):
    """One DDS participant (usually one ROS 2 process)."""


def _raise_fd_limit(need):
    if resource is None:
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = min(max(soft, need), hard if hard != resource.RLIM_INFINITY else need)
        if want > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (ValueError, OSError):
        pass


def _domain_range(spec):
    """'0-101,200' -> [0..101, 200]."""
    out = set()
    for part in str(spec).split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(part))
    return sorted(d for d in out if 0 <= d <= rtps.MAX_DOMAIN)


class Scanner:

    def __init__(self, domains='0-232', probe=True, localhost_probe=True, ifaces=None):
        self.domains = _domain_range(domains)
        self.probe = probe
        self.localhost_probe = localhost_probe
        self.ifaces = ifaces if ifaces is not None else interfaces()
        self.participants = {}      # prefix hex -> Participant
        self.errors = []
        self.listening = []         # domains we could listen on
        self.own = set()
        self._sel = selectors.DefaultSelector()
        self._probe_socks = {}      # domain -> socket

    # ------------------------------------------------------------ sockets --
    def _mcast_ips(self):
        ips = [i['ip'] for i in self.ifaces
               if i.get('up', True) and i.get('multicast', True) and i['kind'] != 'loopback']
        return ips or ['0.0.0.0']

    def _open(self):
        _raise_fd_limit(len(self.domains) * 2 + 64)
        group = socket.inet_aton(rtps.SPDP_GROUP)
        for d in self.domains:
            port = rtps.spdp_port(d)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, 'SO_REUSEPORT'):
                    try:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    except OSError:
                        pass
                # Bound to the group address: only multicast copies reach us, never a
                # unicast packet meant for a DDS process on this machine.
                try:
                    s.bind((rtps.SPDP_GROUP, port))
                except OSError:
                    s.bind(('', port))   # Windows can't bind to a multicast address
                joined = 0
                for ip in self._mcast_ips():
                    try:
                        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                     group + socket.inet_aton(ip))
                        joined += 1
                    except OSError:
                        pass
                if not joined:
                    s.close()
                    continue
                s.setblocking(False)
                self._sel.register(s, selectors.EVENT_READ, ('mcast', d))
                self.listening.append(d)
            except OSError as e:
                self.errors.append('domain %d: %s' % (d, e))
                if getattr(e, 'errno', None) in (23, 24):   # too many open files
                    break
        if self.probe:
            for d in self.domains:
                try:
                    p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                    p.bind(('', 0))
                    p.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
                    p.setblocking(False)
                    self._sel.register(p, selectors.EVENT_READ, ('probe', d))
                    self._probe_socks[d] = p
                except OSError as e:
                    if getattr(e, 'errno', None) in (23, 24):
                        self.errors.append('too many open files: probing fewer domains')
                        break

    def _send_probes(self):
        lan_ips = [i['ip'] for i in self.ifaces if i['kind'] != 'loopback'] or ['127.0.0.1']
        for d, sock in self._probe_socks.items():
            prefix = rtps.new_prefix()
            self.own.add(prefix.hex())
            port = sock.getsockname()[1]
            msg = rtps.build_announcement(prefix, d, lan_ips + ['127.0.0.1'], port)
            for ip in self._mcast_ips():
                try:
                    if ip != '0.0.0.0':
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                        socket.inet_aton(ip))
                    sock.sendto(msg, (rtps.SPDP_GROUP, rtps.spdp_port(d)))
                except OSError:
                    pass
            if self.localhost_probe:
                # Participants limited to this machine (ROS_AUTOMATIC_DISCOVERY_RANGE=
                # LOCALHOST, ROS_LOCALHOST_ONLY=1) only listen on unicast ports.
                for idx in range(10):
                    try:
                        sock.sendto(msg, ('127.0.0.1', rtps.unicast_discovery_port(d, idx)))
                    except OSError:
                        pass

    # --------------------------------------------------------------- scan --
    def run(self, seconds=8.0, on_new=None):
        self._open()
        start = time.monotonic()
        next_probe = start
        probes_left = 2 if self.probe else 0
        while True:
            now = time.monotonic()
            if now - start >= seconds:
                break
            if probes_left and now >= next_probe:
                self._send_probes()
                probes_left -= 1
                next_probe = now + 2.5
            for key, _ in self._sel.select(timeout=0.2):
                via, d = key.data
                try:
                    while True:
                        data, addr = key.fileobj.recvfrom(65535)
                        self._handle(data, addr, via, d, on_new)
                except (BlockingIOError, InterruptedError):
                    pass
                except OSError:
                    pass
        self.close()
        return self.result(time.monotonic() - start)

    def _handle(self, data, addr, via, domain, on_new):
        ann = rtps.parse(data)
        if ann is None or 'prefix' not in ann:
            return
        pfx = ann['prefix']
        if pfx in self.own or ann.get('vendor_id') == rtps.SCANNER_VENDOR:
            return   # ourselves, or another robot-netscan running on the network
        p = self.participants.get(pfx)
        if ann.get('dispose'):
            if p is not None:
                p['left'] = True
            return
        if p is None:
            p = self.participants[pfx] = Participant(prefix=pfx, first_seen=time.time(),
                                                     via=set(), sources=set())
            new = True
        else:
            new = False
        d = ann.get('domain')
        if d is None:
            d = domain
        p['domain'] = d
        p['via'].add('localhost' if addr[0].startswith('127.') and via == 'probe' else via)
        p['sources'].add(addr[0])
        p['last_seen'] = time.time()
        for k in ('vendor_id', 'vendor', 'lease_s', 'locators', 'name', 'user_data', 'ros',
                  'product'):
            if k in ann and ann[k] not in (None, [], ''):
                p[k] = ann[k]
        p.setdefault('properties', {}).update(ann.get('properties', {}))
        _derive(p)
        if new and on_new:
            on_new(p)

    def close(self):
        for key in list(self._sel.get_map().values()):
            try:
                self._sel.unregister(key.fileobj)
                key.fileobj.close()
            except (OSError, KeyError, ValueError):
                pass

    def result(self, elapsed):
        return {'participants': [_public(p) for p in self.participants.values()],
                'domains_listened': len(self.listening),
                'domains_probed': len(self._probe_socks),
                'seconds': round(elapsed, 1), 'errors': self.errors[:5]}


def _derive(p):
    """Host, process and user from what the vendors put into their announcements."""
    props = p.get('properties', {})
    host = props.get('fastdds.physical_data.host') or props.get('__Hostname')
    if host:
        p['hostname'] = host.split(':')[0]
    elif p.get('product'):
        p['hostname'] = p['product'].split('/')[0]
    pid = props.get('fastdds.physical_data.process') or props.get('__Pid')
    if pid and str(pid).isdigit():
        p['pid'] = int(pid)
    if props.get('__ProcessName'):
        p['process'] = props['__ProcessName']
    if props.get('fastdds.physical_data.user'):
        p['user'] = props['fastdds.physical_data.user']
    ptype = props.get('PARTICIPANT_TYPE')
    if ptype and ptype != 'SIMPLE':
        p['discovery'] = ptype.lower()   # Fast DDS discovery server roles
    ips = [ip for ip, _, kind in p.get('locators', []) if ip and kind == rtps.LOCATOR_UDPV4]
    p['ips'] = sorted(set(ips))
    if 'version' not in p and p.get('product'):
        parts = p['product'].split('/')
        if len(parts) > 1:
            p['version'] = parts[1]


def _public(p):
    out = {k: v for k, v in p.items() if k not in ('via', 'sources', 'properties')}
    out['via'] = sorted(p['via'])
    out['source_ips'] = sorted(p['sources'])
    return out


def local_process_name(pid):
    """Name of a local process (Linux), if the pid exists in our namespace."""
    try:
        with open('/proc/%d/cmdline' % pid, 'rb') as f:
            args = [a.decode('utf-8', 'replace') for a in f.read().split(b'\0') if a]
    except OSError:
        return None
    if not args:
        return None
    base = os.path.basename(args[0])
    if base.startswith('python') and len(args) > 1:
        for a in args[1:]:
            if a == '-m':
                continue
            if not a.startswith('-'):
                return os.path.basename(a)
    return base
