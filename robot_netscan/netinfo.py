# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""This machine's network interfaces and the ROS / DDS settings in its environment."""

import ipaddress
import os
import platform
import re
import shutil
import socket
import struct
import subprocess

ENV_KEYS = ('ROS_DISTRO', 'ROS_DOMAIN_ID', 'RMW_IMPLEMENTATION', 'ROS_AUTOMATIC_DISCOVERY_RANGE',
            'ROS_STATIC_PEERS', 'ROS_LOCALHOST_ONLY', 'ROS_DISCOVERY_SERVER',
            'ROS_SUPER_CLIENT', 'FASTRTPS_DEFAULT_PROFILES_FILE', 'FASTDDS_DEFAULT_PROFILES_FILE',
            'FASTDDS_BUILTIN_TRANSPORTS', 'CYCLONEDDS_URI', 'ZENOH_ROUTER_CONFIG_URI',
            'ZENOH_SESSION_CONFIG_URI')

VPN_PREFIXES = ('tun', 'tap', 'wg', 'tailscale', 'utun', 'ppp', 'zt', 'CloudflareWARP', 'ipsec')
VIRTUAL_PREFIXES = ('docker', 'br-', 'veth', 'virbr', 'vmnet', 'vboxnet', 'bridge', 'cni',
                    'flannel', 'cali', 'lxc', 'podman')


class Interface(dict):
    """name, ip, prefixlen, up, multicast, kind (lan, loopback, vpn, virtual)."""

    def network(self):
        return ipaddress.ip_network('%s/%d' % (self['ip'], self['prefixlen']), strict=False)


def interfaces():
    """IPv4 interfaces of this machine (Linux `ip` or kernel ioctl, BSD/macOS `ifconfig`)."""
    found = _from_ip() if shutil.which('ip') else []
    if not found and os.path.isdir('/sys/class/net'):
        found = _from_kernel()
    if not found and shutil.which('ifconfig'):
        found = _from_ifconfig()
    if not found:  # last resort: the address used for the default route
        ip = default_ip()
        if ip:
            found = [Interface(name='?', ip=ip, prefixlen=24, up=True, multicast=True)]
    for i in found:
        i['kind'] = _kind(i)
    return found


def _kind(i):
    name = i['name']
    if i['ip'].startswith('127.'):
        return 'loopback'
    if name.startswith(VPN_PREFIXES) or i['ip'].startswith('100.') and \
            ipaddress.ip_address(i['ip']) in ipaddress.ip_network('100.64.0.0/10'):
        return 'vpn'
    if name.startswith(VIRTUAL_PREFIXES):
        return 'virtual'
    return 'lan'


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def _from_ip():
    out = []
    flags = {}
    for line in _run(['ip', '-o', 'link', 'show']).splitlines():
        m = re.match(r'\d+:\s+([^:@]+)[^<]*<([^>]*)>', line)
        if m:
            flags[m.group(1)] = m.group(2).split(',')
    for line in _run(['ip', '-o', '-4', 'addr', 'show']).splitlines():
        m = re.match(r'\d+:\s+(\S+)\s+inet\s+([\d.]+)/(\d+)', line)
        if not m:
            continue
        name = m.group(1)
        f = flags.get(name, [])
        out.append(Interface(name=name, ip=m.group(2), prefixlen=int(m.group(3)),
                             up='UP' in f or 'LOWER_UP' in f, multicast='MULTICAST' in f))
    return out


def _from_kernel():
    """Linux without iproute2 (minimal containers): ask the kernel per interface."""
    import fcntl
    out = []
    for _, name in socket.if_nameindex():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            req = struct.pack('256s', name.encode()[:15])
            ip = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, req)[20:24])     # SIOCGIFADDR
            mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x891b, req)[20:24])   # SIOCGIFNETMASK
            flags = struct.unpack('H', fcntl.ioctl(s.fileno(), 0x8913, req)[16:18])[0]
        except OSError:
            continue
        finally:
            s.close()
        out.append(Interface(name=name, ip=ip,
                             prefixlen=ipaddress.ip_network('0.0.0.0/' + mask).prefixlen,
                             up=bool(flags & 0x1), multicast=bool(flags & 0x1000)))
    return out


def _from_ifconfig():
    out, name, fl = [], None, []
    for line in _run(['ifconfig']).splitlines():
        m = re.match(r'^(\S+?):? flags=\d+<([^>]*)>', line)
        if m:
            name, fl = m.group(1), m.group(2).split(',')
            continue
        m = re.search(r'inet (?:addr:)?([\d.]+).*?(?:netmask (0x[0-9a-f]+|[\d.]+)|Mask:([\d.]+))',
                      line)
        if m and name:
            mask = m.group(2) or m.group(3)
            if mask.startswith('0x'):
                prefix = bin(int(mask, 16)).count('1')
            else:
                prefix = ipaddress.ip_network('0.0.0.0/' + mask).prefixlen
            out.append(Interface(name=name, ip=m.group(1), prefixlen=prefix, up='UP' in fl,
                                 multicast='MULTICAST' in fl))
    return out


def default_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))   # no packet is sent
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return None


def environment():
    """ROS / DDS environment variables of the shell running the scan."""
    return {k: os.environ[k] for k in ENV_KEYS if os.environ.get(k)}


def platform_hints():
    """Facts about where we run that change how discovery behaves."""
    h = {'system': platform.system(), 'hostname': socket.gethostname()}
    try:
        with open('/proc/version') as f:
            if 'microsoft' in f.read().lower():
                h['wsl'] = True
    except OSError:
        pass
    if os.path.exists('/.dockerenv') or os.path.exists('/run/.containerenv'):
        h['container'] = True
    h['firewall'] = _firewall()
    return h


def _firewall():
    """Best-effort: is a host firewall active that may drop discovery traffic?"""
    system = platform.system()
    if system == 'Linux':
        if shutil.which('ufw'):
            out = _run(['ufw', 'status'])
            if 'Status: active' in out:
                return 'ufw active'
        if shutil.which('firewall-cmd'):
            if _run(['firewall-cmd', '--state']).strip() == 'running':
                return 'firewalld running'
    elif system == 'Darwin':
        out = _run(['/usr/libexec/ApplicationFirewall/socketfilterfw', '--getglobalstate'])
        if 'enabled' in out.lower():
            return 'macOS firewall enabled'
    return None


def zenoh_router_local():
    """True if a Zenoh router (rmw_zenoh's zenohd) listens on this machine."""
    try:
        with socket.create_connection(('127.0.0.1', 7447), timeout=0.3):
            return True
    except OSError:
        return False
