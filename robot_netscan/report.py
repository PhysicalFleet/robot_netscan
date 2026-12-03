# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""Render a scan for the terminal, Markdown or JSON."""

import json
import os
import sys

from .diagnose import machines_by_domain, PROBLEM, WARN, INFO, OK

ICONS = {PROBLEM: '✖', WARN: '▲', INFO: '●', OK: '✔'}
COLORS = {PROBLEM: '31', WARN: '33', INFO: '36', OK: '32', 'dim': '2', 'bold': '1'}


def _color(enabled):
    def c(text, style):
        return '\033[%sm%s\033[0m' % (COLORS[style], text) if enabled else text
    return c


def use_color(stream=sys.stdout):
    return stream.isatty() and not os.environ.get('NO_COLOR') and os.environ.get('TERM') != 'dumb'


def _process_label(p):
    name = p.get('process') or (p.get('name') if p.get('name') not in (None, '', '/') else '')
    bits = []
    if p.get('nodes'):
        bits.append(', '.join(p['nodes'][:6]) + (' +%d' % (len(p['nodes']) - 6)
                                                  if len(p['nodes']) > 6 else ''))
    if name:
        bits.append(name)
    if p.get('pid'):
        bits.append('pid %d' % p['pid'])
    if p.get('user'):
        bits.append(p['user'])
    return ' '.join(bits) or 'process'


def text(scan, findings, you, me, verbose=False, color=False):
    c = _color(color)
    parts = scan['participants']
    lines = []
    lines.append(c('ROS 2 network scan', 'bold') + c(
        '  ·  %.0f s, %d domains  ·  from %s (%s)' % (
            scan['seconds'], scan['domains_listened'], me['hostname'],
            ', '.join('%s %s' % (i['ip'], i['name']) for i in me['ifaces']
                      if i['kind'] == 'lan')[:90] or 'no LAN interface'), 'dim'))
    if you:
        lines.append(c('Your shell: ', 'dim') + 'ROS_DOMAIN_ID=%s%s  RMW=%s%s' % (
            you['domain'], ' (default)' if you['domain_default'] else '',
            you['rmw'] or 'default', ('  ROS %s' % you['distro']) if you['distro'] else ''))
    else:
        lines.append(c('No ROS 2 environment sourced in this shell: showing what is on the '
                       'network.', 'dim'))
    lines.append('')
    if not parts:
        lines.append('Nothing answered.')
    groups = machines_by_domain(parts)
    for dom in sorted(groups, key=lambda d: (d is None, d)):
        machines = groups[dom]
        n = sum(len(v) for v in machines.values())
        ros = sum(1 for v in machines.values() for p in v if p.get('ros'))
        mine = you and you['domain'] == dom
        head = 'DOMAIN %s' % dom
        lines.append(c(head, 'bold') + c('  ·  %d machine%s  ·  %d participant%s%s%s' % (
            len(machines), '' if len(machines) == 1 else 's', n, '' if n == 1 else 's',
            '' if ros == n else ', %d ROS 2' % ros, '  ← your domain' if mine else ''), 'dim'))
        for (label, ip), ps in sorted(machines.items(), key=lambda kv: kv[0][0] != 'this machine'):
            vendors = sorted({p.get('vendor', '?') for p in ps})
            users = sorted({p['user'] for p in ps if p.get('user')})
            node_names = sorted({n for p in ps for n in p.get('nodes', [])})
            if node_names and not verbose:
                extra = '  ' + c(', '.join(node_names[:5]) + (' +%d' % (len(node_names) - 5)
                                                               if len(node_names) > 5 else ''),
                                 'dim')
            else:
                extra = ''
            lines.append('  %-22s %-16s %-24s %d process%s%s%s' % (
                label[:22], '' if ip == 'local' else ip, ', '.join(vendors)[:24], len(ps),
                '' if len(ps) == 1 else 'es', ('  ' + c('user ' + ', '.join(users), 'dim'))
                if users else '', extra))
            if verbose:
                for p in sorted(ps, key=lambda p: (p.get('pid') or 0)):
                    lines.append(c('      %s  %s%s%s' % (
                        _process_label(p), 'via ' + '+'.join(p['via']),
                        ('  ' + ', '.join(p['ips'])) if p.get('ips') else '',
                        '' if p.get('ros') else '  (not ROS)'), 'dim'))
        lines.append('')
    if findings:
        lines.append(c('FINDINGS', 'bold'))
        for f in findings:
            lines.append(c('%s %s' % (ICONS[f['level']], f['title']), f['level']))
            if f['detail']:
                lines.append('    ' + f['detail'])
            if f['fix']:
                lines.append('    ' + c('fix: ', 'bold') + f['fix'])
    return '\n'.join(lines) + '\n'


def markdown(scan, findings, you, me):
    out = ['# ROS 2 network scan', '',
           'From `%s`, %.0f s on %d domains.' % (me['hostname'], scan['seconds'],
                                                scan['domains_listened']), '']
    if you:
        out.append('Shell: `ROS_DOMAIN_ID=%s` `RMW=%s`' % (you['domain'], you['rmw'] or
                                                            'default'))
        out.append('')
    out += ['| domain | machine | ip | middleware | processes |', '|---|---|---|---|---|']
    groups = machines_by_domain(scan['participants'])
    for dom in sorted(groups, key=lambda d: (d is None, d)):
        for (label, ip), ps in groups[dom].items():
            out.append('| %s | %s | %s | %s | %d |' % (
                dom, label, '' if ip == 'local' else ip,
                ', '.join(sorted({p.get('vendor', '?') for p in ps})), len(ps)))
    out.append('')
    if findings:
        out.append('## Findings')
        for f in findings:
            out.append('- **%s** %s' % (f['level'].upper(), f['title']))
            if f['detail']:
                out.append('  - %s' % f['detail'])
            if f['fix']:
                out.append('  - Fix: %s' % f['fix'])
    return '\n'.join(out) + '\n'


def as_json(scan, findings, you, me):
    return json.dumps({'from': me, 'you': you, 'scan': scan, 'findings': findings}, indent=1,
                      default=str)


_ = (INFO, OK)
