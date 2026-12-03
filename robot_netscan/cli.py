# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""Command line: scan (default), hello."""

import argparse
import json
import socket
import sys

from . import __version__, diagnose, hello, netinfo, nodes, report
from .scan import local_process_name, Scanner


def _me(ifaces):
    return {'hostname': socket.gethostname(),
            'ifaces': [{k: i[k] for k in ('name', 'ip', 'kind')} for i in ifaces]}


def cmd_scan(args):
    ifaces = netinfo.interfaces()
    env = netinfo.environment()
    hints = netinfo.platform_hints()
    live = not (args.json or args.markdown) and sys.stderr.isatty()
    count = [0]

    def on_new(p):
        count[0] += 1
        if live:
            sys.stderr.write('\rlistening on all domains... %d participant%s found   '
                             % (count[0], '' if count[0] == 1 else 's'))
            sys.stderr.flush()

    if live:
        sys.stderr.write('listening on all domains...')
        sys.stderr.flush()
    scan = Scanner(domains=args.domains, probe=not args.passive, ifaces=ifaces).run(
        args.seconds, on_new)
    if live:
        sys.stderr.write('\r' + ' ' * 60 + '\r')
    for p in scan['participants']:
        if p.get('pid') and 'process' not in p and set(p['source_ips']) & (
                {i['ip'] for i in ifaces} | {'127.0.0.1'}):
            name = local_process_name(p['pid'])
            if name:
                p['process'] = name
    if not args.no_nodes and nodes.available():
        doms = sorted({p['domain'] for p in scan['participants'] if p.get('ros')})
        if live and doms:
            sys.stderr.write('reading node names on domain%s %s...' % (
                '' if len(doms) == 1 else 's', ', '.join(map(str, doms))))
            sys.stderr.flush()
        names = nodes.node_names(doms)
        if live and doms:
            sys.stderr.write('\r' + ' ' * 70 + '\r')
        for p in scan['participants']:
            found = names.get(p.get('domain'), {}).get(p['prefix'])
            if found:
                p['nodes'] = found
    findings = diagnose.diagnose(scan, ifaces, env, hints, netinfo.zenoh_router_local())
    you = diagnose.your_setup(env)
    me = _me(ifaces)
    if args.json:
        print(report.as_json(scan, findings, you, me))
    elif args.markdown:
        print(report.markdown(scan, findings, you, me))
    else:
        sys.stdout.write(report.text(scan, findings, you, me, verbose=args.verbose,
                                     color=report.use_color()))
    if args.fail_on_problem and any(f['level'] == 'problem' for f in findings):
        return 1
    return 0


def cmd_hello(args):
    ifaces = netinfo.interfaces()
    print('Saying hello on the network for %d s. Run the same command on the other machine.'
          % args.seconds)

    def on_event(kind, p):
        if kind == 'heard':
            print('  heard %s (%s) by multicast' % (p['host'], p['ip']))
        else:
            print('  %s (%s) answered: round trip %.1f ms' % (p['host'], p['ip'], p['rtt_ms']))

    peers = hello.run(args.seconds, ifaces, on_event)
    print()
    if not peers:
        print('Nobody answered. If the other machine ran the same command at the same time, '
              'multicast does not get through between them: check Wi-Fi client isolation, '
              'VLANs/subnets, VPNs and firewalls (UDP port 7399 and 7400+).')
        return 1
    for p in peers:
        both = p['multicast_in'] and p['replied']
        print('%s %s (%s): multicast %s, unicast %s%s' % (
            '✔' if both else '▲', p['host'], p['ip'],
            'ok' if p['multicast_in'] else 'not heard',
            'ok' if p['replied'] else 'no answer',
            ', %.1f ms' % p['rtt_ms'] if p['rtt_ms'] is not None else ''))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='robot-netscan',
        description='See every ROS 2 / DDS participant on your network, on every domain, '
                    'and why machines can\'t see each other.')
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='cmd')
    s = sub.add_parser('scan', help='scan the network (default)')
    h = sub.add_parser('hello', help='two-machine multicast check: run it on both machines')
    h.add_argument('-s', '--seconds', type=float, default=15)
    for p in (parser, s):
        p.add_argument('-s', '--seconds', type=float, default=8,
                       help='how long to listen (default 8)')
        p.add_argument('-d', '--domains', default='0-232',
                       help='domains to scan, e.g. 0-101 or 0,42 (default all: 0-232)')
        p.add_argument('--passive', action='store_true',
                       help='only listen; never announce ourselves (slower to find Cyclone DDS)')
        p.add_argument('-v', '--verbose', action='store_true', help='list every process')
        p.add_argument('--no-nodes', action='store_true',
                       help="don't look up ROS node names (needs ROS 2 sourced)")
        p.add_argument('--json', action='store_true', help='machine-readable output')
        p.add_argument('--markdown', action='store_true', help='Markdown, for issues and chat')
        p.add_argument('--fail-on-problem', action='store_true',
                       help='exit 1 if a problem is found (for scripts and CI)')
    args = parser.parse_args(argv)
    if args.cmd == 'hello':
        return cmd_hello(args)
    return cmd_scan(args)


_ = json

if __name__ == '__main__':
    sys.exit(main())
