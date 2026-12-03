# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""Turn a scan into findings: what's on the network, and why machines can't see each other."""

import ipaddress

from . import rtps

PROBLEM, WARN, INFO, OK = 'problem', 'warning', 'info', 'ok'
RANK = {PROBLEM: 0, WARN: 1, INFO: 2, OK: 3}


def finding(level, title, detail='', fix=''):
    return {'level': level, 'title': title, 'detail': detail, 'fix': fix}


def classify(participants, ifaces):
    """Mark each participant local/remote and group them into machines."""
    local_ips = {i['ip'] for i in ifaces} | {'127.0.0.1'}
    for p in participants:
        srcs = set(p.get('source_ips', []))
        p['local'] = bool(srcs & local_ips) or all(s.startswith('127.') for s in srcs)
        remote_src = sorted(s for s in srcs if s not in local_ips and not s.startswith('127.'))
        p['machine_ip'] = remote_src[0] if remote_src and not p['local'] else \
            (sorted(srcs)[0] if srcs else '?')
        p['machine'] = p.get('hostname') or p['machine_ip']
    return participants


def machines_by_domain(participants):
    out = {}
    for p in participants:
        dom = out.setdefault(p.get('domain'), {})
        key = ('this machine' if p['local'] else p['machine'], p['machine_ip'] if not p['local']
               else 'local')
        dom.setdefault(key, []).append(p)
    return out


def your_setup(env):
    """Your domain and middleware as ROS 2 would pick them, or None if ROS isn't sourced."""
    if not env.get('ROS_DISTRO') and 'ROS_DOMAIN_ID' not in env:
        return None
    try:
        domain = int(env.get('ROS_DOMAIN_ID', '0') or 0)
    except ValueError:
        domain = None
    rmw = env.get('RMW_IMPLEMENTATION') or ''
    return {'domain': domain, 'domain_default': 'ROS_DOMAIN_ID' not in env, 'rmw': rmw,
            'distro': env.get('ROS_DISTRO')}


def diagnose(scan, ifaces, env, hints, zenoh_local=False):
    parts = classify(scan['participants'], ifaces)
    ros = [p for p in parts if p.get('ros')]
    you = your_setup(env)
    out = []
    add = out.append
    lan_nets = [i.network() for i in ifaces if i['kind'] in ('lan', 'virtual')]

    # --- your own environment -------------------------------------------------
    rng = (env.get('ROS_AUTOMATIC_DISCOVERY_RANGE') or '').upper()
    if env.get('ROS_LOCALHOST_ONLY') == '1' or rng in ('LOCALHOST', 'OFF'):
        add(finding(WARN, 'Your ROS environment only discovers this machine',
                    'ROS_LOCALHOST_ONLY=%s, ROS_AUTOMATIC_DISCOVERY_RANGE=%s: nodes you start '
                    'from this shell will not see other machines.'
                    % (env.get('ROS_LOCALHOST_ONLY', '-'), rng or '-'),
                    'unset ROS_LOCALHOST_ONLY; export ROS_AUTOMATIC_DISCOVERY_RANGE=SUBNET'))
    if (env.get('RMW_IMPLEMENTATION') or '').startswith('rmw_zenoh'):
        add(finding(INFO, 'Your middleware is Zenoh',
                    'RMW_IMPLEMENTATION=rmw_zenoh_cpp: your nodes talk through a Zenoh router, '
                    'not DDS. This scan shows DDS participants; Zenoh and DDS nodes never see '
                    'each other.',
                    'Use the same RMW_IMPLEMENTATION on every machine.'))
    if zenoh_local:
        add(finding(INFO, 'A Zenoh router runs on this machine (port 7447)',
                    'Nodes using rmw_zenoh connect through it and do not appear in a DDS scan.'))

    # --- nothing at all -----------------------------------------------------
    if not parts:
        causes = ['no ROS 2 / DDS program is running on this network right now',
                  'multicast is blocked: Wi-Fi "client isolation" or guest networks, VPNs, '
                  'different subnets, or a firewall',
                  'your robots use a Fast DDS discovery server, static peers or Zenoh']
        if hints.get('wsl'):
            causes.insert(0, 'WSL2 uses NAT networking, which drops multicast')
        if hints.get('container'):
            causes.insert(0, 'this runs in a container without host networking')
        add(finding(PROBLEM if you else WARN, 'No DDS participant answered on any domain',
                    'Possible causes: ' + '; '.join(causes) + '.',
                    'Start a node (ros2 run demo_nodes_cpp talker) and scan again; run the '
                    '`hello` check on two machines to test multicast between them.'))

    # --- domains ------------------------------------------------------------
    doms = {}
    for p in ros:
        doms.setdefault(p['domain'], set()).add(p['machine'] if not p['local'] else
                                                'this machine')
    if you and you['domain'] is not None and ros:
        mine = doms.get(you['domain'], set())
        others = {d: m for d, m in doms.items() if d != you['domain']}
        if not mine and others:
            best = max(others.items(), key=lambda kv: len(kv[1]))
            add(finding(PROBLEM, 'You are on domain %d, but ROS 2 is running on domain %s'
                        % (you['domain'], ', '.join(str(d) for d in sorted(others))),
                        'ROS_DOMAIN_ID=%d%s here. Nodes on other domains are invisible to you: %s.'
                        % (you['domain'], ' (the default)' if you['domain_default'] else '',
                           '; '.join('domain %d on %s' % (d, ', '.join(sorted(m)))
                                     for d, m in sorted(others.items()))),
                        'export ROS_DOMAIN_ID=%d' % best[0]))
        elif others:
            add(finding(INFO, 'Other domains are in use too',
                        '; '.join('domain %d on %s' % (d, ', '.join(sorted(m)))
                                  for d, m in sorted(others.items())) + '.'))

    # --- reachability -------------------------------------------------------
    remote = [p for p in ros if not p['local']]
    if ros and not remote and not any(not p['local'] for p in parts):
        add(finding(INFO, 'Only processes on this machine answered',
                    'If your robot is another computer on this network, its discovery traffic '
                    'is not reaching this machine (or it is switched off).',
                    'Run the `hello` check on both machines. Common causes: Wi-Fi client '
                    'isolation, different subnets or VLANs, VPNs, firewalls.'))
    for p in remote:
        locs = [ip for ip in p.get('ips', [])]
        if not locs:
            continue
        reachable = [ip for ip in locs if ip == p['machine_ip'] or
                     any(ipaddress.ip_address(ip) in n for n in lan_nets)]
        if not reachable:
            add(finding(PROBLEM, 'A process on %s advertises addresses this machine cannot '
                        'reach' % p['machine'],
                        'Domain %s, %s: it asks to be contacted at %s, but it sends from %s. '
                        'This usually means a container on a bridge network or the wrong '
                        'network interface, so discovery works one way and data never flows.'
                        % (p['domain'], _who(p), ', '.join(locs), p['machine_ip']),
                        'Run the container with --network host (Docker), or pin DDS to the '
                        'right interface (Cyclone: CYCLONEDDS_URI General/Interfaces; '
                        'Fast DDS: an interface allowlist in its XML profile).'))
    only_local = [p for p in ros if p['via'] == ['localhost']]
    if only_local:
        add(finding(INFO, '%d process(es) here only talk to this machine' % len(only_local),
                    'They answered on the loopback interface but never announced themselves on '
                    'the network (ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST or '
                    'ROS_LOCALHOST_ONLY=1): ' + ', '.join(sorted({_who(p) for p in
                                                                  only_local})[:6]) + '.',
                    'Set ROS_AUTOMATIC_DISCOVERY_RANGE=SUBNET where they are started if other '
                    'machines must see them.'))

    # --- middleware mix -----------------------------------------------------
    for d, ps in _by(ros, 'domain').items():
        # only middlewares ROS 2 itself can use (unknown vendors are other DDS programs)
        vendors = sorted({p['vendor'] for p in ps if p.get('vendor_id') in rtps.VENDOR_RMW})
        if len(vendors) > 1:
            add(finding(INFO, 'Domain %s mixes DDS implementations: %s' % (d, ', '.join(vendors)),
                        'Different RMW implementations interoperate for common cases, but QoS '
                        'defaults, large messages and services can behave differently.',
                        'Prefer one RMW_IMPLEMENTATION across the robot and your laptop.'))
    for p in parts:
        if p.get('discovery') in ('server', 'backup', 'client', 'super_client'):
            add(finding(INFO, 'A Fast DDS discovery server setup is in use on domain %s'
                        % p['domain'],
                        '%s is a discovery %s. Machines must point at the server to see each '
                        'other.' % (_who(p), p['discovery'].replace('_', ' ')),
                        'export ROS_DISCOVERY_SERVER=<server ip>:11811 on each machine.'))
            break

    # --- names --------------------------------------------------------------
    hosts = {}
    for p in parts:
        if p.get('hostname') and not p['local']:
            hosts.setdefault(p['hostname'], set()).add(p['machine_ip'])
    for name, ips in hosts.items():
        if len(ips) > 1:
            add(finding(WARN, 'Several machines are called %s' % name,
                        'Seen from %s. Cloned SD cards often keep the same hostname, which '
                        'makes logs and tools confusing.' % ', '.join(sorted(ips)),
                        'Give each machine its own hostname (sudo hostnamectl set-hostname ...).'))

    # --- where we run -------------------------------------------------------
    if hints.get('wsl'):
        add(finding(WARN, 'Running in WSL2',
                    'WSL2 normally uses NAT networking, which drops multicast between Windows '
                    'and other machines.',
                    'Use mirrored networking: [wsl2] networkingMode=mirrored in .wslconfig.'))
    if hints.get('container'):
        add(finding(INFO, 'Running inside a container',
                    'Without host networking a container only sees its own Docker network.',
                    'docker run --network host ...'))
    vpns = [i for i in ifaces if i['kind'] == 'vpn']
    if vpns and not remote:
        add(finding(INFO, 'VPN interfaces here: %s' % ', '.join(i['name'] for i in vpns),
                    'DDS multicast discovery does not cross VPNs such as Tailscale, WireGuard '
                    'or Cloudflare WARP.',
                    'Across a VPN use ROS_STATIC_PEERS=<robot ip> (Jazzy and newer) or a Fast DDS '
                    'discovery server.'))
    if hints.get('firewall') and you:
        d = you['domain'] or 0
        add(finding(INFO, 'A firewall is active here (%s)' % hints['firewall'],
                    'DDS needs UDP ports %d-%d for domain %d.' % (7400 + 250 * d,
                                                                  7400 + 250 * d + 249, d),
                    'sudo ufw allow %d:%d/udp' % (7400 + 250 * d, 7400 + 250 * d + 249)
                    if 'ufw' in hints['firewall'] else 'Allow those UDP ports.'))
    if not any(i['kind'] in ('lan', 'virtual') and i.get('multicast', True) for i in ifaces):
        add(finding(PROBLEM, 'No network interface here supports multicast',
                    'DDS discovery needs multicast unless you configure peers by hand.'))

    if remote and you and any(p['domain'] == you['domain'] for p in remote):
        ms = sorted({p['machine'] for p in remote if p['domain'] == you['domain']})
        add(finding(OK, 'This machine hears %d other machine(s) on your domain %d: %s'
                    % (len(ms), you['domain'], ', '.join(ms))))
    out.sort(key=lambda f: RANK[f['level']])
    return out


def _by(items, key):
    out = {}
    for x in items:
        out.setdefault(x.get(key), []).append(x)
    return out


def _who(p):
    bits = [p.get('process') or '']
    if p.get('pid'):
        bits.append('pid %d' % p['pid'])
    if p.get('user'):
        bits.append('user %s' % p['user'])
    s = ' '.join(b for b in bits if b).strip()
    return '%s (%s)' % (s, p.get('vendor', '?')) if s else p.get('vendor', 'a process')


_ = rtps
