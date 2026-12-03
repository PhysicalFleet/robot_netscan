# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""
Two-machine check: does multicast (and unicast) get from this machine to the others?

Run the same command on two machines on the network. Each multicasts a small beacon
once a second and answers the beacons it hears with a unicast reply, so both sides
learn whether multicast works in each direction and the round-trip time.
"""

import json
import os
import socket
import struct
import time

GROUP = '239.255.0.1'
PORT = 7399            # just below DDS domain 0 discovery (7400): same multicast path
MAGIC = 'robot-netscan-hello/1'


def run(seconds=15.0, ifaces=(), on_event=None):
    me = {'magic': MAGIC, 'id': os.urandom(4).hex(), 'host': socket.gethostname()}
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, 'SO_REUSEPORT'):
        try:
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    try:
        rx.bind((GROUP, PORT))
    except OSError:
        rx.bind(('', PORT))
    ips = [i['ip'] for i in ifaces if i['kind'] != 'loopback'] or ['0.0.0.0']
    for ip in ips:
        try:
            rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                          socket.inet_aton(GROUP) + socket.inet_aton(ip))
        except OSError:
            pass
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    tx.bind(('', 0))
    tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    rx.settimeout(0.2)
    tx.settimeout(0.0)
    peers = {}
    end = time.monotonic() + seconds
    next_send = 0.0
    seq = 0
    while time.monotonic() < end:
        now = time.monotonic()
        if now >= next_send:
            seq += 1
            msg = dict(me, kind='beacon', seq=seq, t=time.time(), reply_port=tx.getsockname()[1])
            for ip in ips:
                try:
                    if ip != '0.0.0.0':
                        tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                      socket.inet_aton(ip))
                    tx.sendto(json.dumps(msg).encode(), (GROUP, PORT))
                except OSError:
                    pass
            next_send = now + 1.0
        for sock in (rx, tx):
            try:
                data, addr = sock.recvfrom(4096)
            except (socket.timeout, BlockingIOError, OSError):
                continue
            try:
                m = json.loads(data.decode())
            except (ValueError, UnicodeDecodeError):
                continue
            if m.get('magic') != MAGIC or m.get('id') == me['id']:
                continue
            p = peers.setdefault(m['id'], {'host': m.get('host'), 'ip': addr[0],
                                           'multicast_in': False, 'replied': False,
                                           'rtt_ms': None})
            if m.get('kind') == 'beacon':
                new = not p['multicast_in']
                p['multicast_in'] = True
                reply = dict(me, kind='reply', echo_t=m.get('t'))
                try:
                    tx.sendto(json.dumps(reply).encode(), (addr[0], int(m['reply_port'])))
                except (OSError, ValueError, KeyError):
                    pass
                if new and on_event:
                    on_event('heard', p)
            elif m.get('kind') == 'reply' and m.get('echo_t'):
                rtt = (time.time() - float(m['echo_t'])) * 1000.0
                new = not p['replied']
                p['replied'] = True
                p['rtt_ms'] = round(rtt, 1) if p['rtt_ms'] is None else round(
                    min(p['rtt_ms'], rtt), 1)
                if new and on_event:
                    on_event('reply', p)
    rx.close()
    tx.close()
    return list(peers.values())


_ = struct
