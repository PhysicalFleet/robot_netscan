# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""
RTPS (DDS wire protocol) pieces needed to find participants on a network.

Only the participant discovery protocol (SPDP) is implemented: parsing the
announcements every DDS participant multicasts, and building a minimal one of our
own so that quiet participants answer straight away. No data is ever read from
or written to the robot's topics.
"""

import os
import socket
import struct

SPDP_GROUP = '239.255.0.1'
MAX_DOMAIN = 232

PID_SENTINEL = 0x0001
PID_PARTICIPANT_LEASE_DURATION = 0x0002
PID_DOMAIN_ID = 0x000f
PID_USER_DATA = 0x002c
PID_DEFAULT_UNICAST_LOCATOR = 0x0031
PID_METATRAFFIC_UNICAST_LOCATOR = 0x0032
PID_METATRAFFIC_MULTICAST_LOCATOR = 0x0033
PID_DEFAULT_MULTICAST_LOCATOR = 0x0048
PID_PROTOCOL_VERSION = 0x0015
PID_VENDORID = 0x0016
PID_PARTICIPANT_GUID = 0x0050
PID_BUILTIN_ENDPOINT_SET = 0x0058
PID_PROPERTY_LIST = 0x0059
PID_ENTITY_NAME = 0x0062
PID_VENDOR_PRODUCT = 0x8007          # vendor specific; Cyclone puts host/version/OS here

ENTITYID_SPDP_WRITER = b'\x00\x01\x00\xc2'
ENTITYID_SPDP_READER = b'\x00\x01\x00\xc7'
ENTITYID_PARTICIPANT = b'\x00\x00\x01\xc1'

LOCATOR_UDPV4 = 1
LOCATOR_UDPV6 = 2
LOCATOR_SHM = 16

# Registered RTPS vendor ids (OMG DDSI-RTPS vendor id list).
VENDORS = {
    0x0101: 'RTI Connext DDS', 0x0102: 'OpenSplice', 0x0103: 'OpenDDS',
    0x0104: 'MilSOFT', 0x0105: 'InterCOM DDS', 0x0106: 'CoreDX', 0x0107: 'Tamoa',
    0x0108: 'Twin Oaks', 0x0109: 'Lakota', 0x010a: 'RTI Connext Micro',
    0x010b: 'GurumDDS', 0x010c: 'Dust DDS', 0x010d: 'Hopper', 0x010e: 'Hopper',
    0x010f: 'Fast DDS', 0x0110: 'Cyclone DDS', 0x0111: 'RTI Connext Micro',
    0x0112: 'GurumDDS', 0x0113: 'Hopper', 0x0114: 'Hopper', 0x0115: 'InterCOM DDS',
    0x0116: 'Dust DDS', 0x0117: 'RustDDS', 0x0118: 'NDDS', 0x0119: 'Zenoh-DDS bridge',
}
# What `RMW_IMPLEMENTATION` a ROS 2 user sets to get this vendor.
VENDOR_RMW = {0x010f: 'rmw_fastrtps_cpp', 0x0110: 'rmw_cyclonedds_cpp',
              0x0101: 'rmw_connextdds', 0x0111: 'rmw_connextdds',
              0x0112: 'rmw_gurumdds_cpp', 0x010b: 'rmw_gurumdds_cpp'}


def spdp_port(domain):
    """Well-known multicast discovery port of a domain (RTPS PB=7400, DG=250, d0=0)."""
    return 7400 + 250 * int(domain)


def unicast_discovery_port(domain, participant_index):
    """Discovery port a participant listens on for unicast discovery (d1=10, PG=2)."""
    return 7400 + 250 * int(domain) + 10 + 2 * int(participant_index)


def domain_of_port(port):
    if port < 7400:
        return None
    d, rest = divmod(port - 7400, 250)
    return d if rest == 0 and d <= MAX_DOMAIN else None


SCANNER_VENDOR = 0x01ff   # what robot-netscan itself announces as


def vendor_name(vendor_id):
    return VENDORS.get(vendor_id, 'unknown DDS (0x%04x)' % vendor_id)


class Announcement(dict):
    """A parsed SPDP participant announcement (a plain dict with known keys)."""


def parse(data):
    """
    Parse one RTPS datagram; return an Announcement for an SPDP DATA, else None.

    Keys: prefix (hex), vendor_id, vendor, domain (if announced), lease_s, locators
    (unicast [(ip, port, kind)]), name, user_data, properties (dict), product, ros
    (True if it carries a ROS 2 enclave), dispose (True for a "goodbye").
    """
    if len(data) < 20 or data[:4] != b'RTPS':
        return None
    vendor_id = (data[6] << 8) | data[7]
    prefix = bytes(data[8:20])
    off = 20
    while off + 4 <= len(data):
        sid, flags = data[off], data[off + 1]
        le = flags & 1
        (length,) = struct.unpack_from('<H' if le else '>H', data, off + 2)
        body = off + 4
        end = len(data) if length == 0 else body + length
        if end > len(data):
            return None
        if sid == 0x15:  # DATA
            ann = _parse_data(data, body, end, le, flags)
            if ann is not None:
                ann.setdefault('prefix', prefix.hex())
                ann['vendor_id'] = vendor_id
                ann['vendor'] = vendor_name(vendor_id)
                return ann
        off = end
    return None


def _parse_data(data, body, end, le, flags):
    if body + 20 > end:
        return None
    e = '<' if le else '>'
    (to_inline,) = struct.unpack_from(e + 'H', data, body + 2)
    if bytes(data[body + 8:body + 12]) != ENTITYID_SPDP_WRITER:
        return None
    pos = body + 4 + to_inline
    dispose = False
    if flags & 0x02:  # inline QoS: look for a status info "disposed/unregistered"
        pos, dispose = _inline_qos(data, pos, end, e)
        if pos is None:
            return None
    if not flags & 0x04 or pos + 4 > end:
        ann = Announcement(dispose=True) if dispose else None
        return ann
    rep = bytes(data[pos:pos + 2])
    pe = '<' if rep in (b'\x00\x03', b'\x00\x01') else '>'
    pos += 4
    ann = Announcement(locators=[], properties={}, dispose=dispose)
    while pos + 4 <= end:
        pid, plen = struct.unpack_from(pe + 'HH', data, pos)
        pos += 4
        if pid == PID_SENTINEL:
            break
        val = bytes(data[pos:pos + plen])
        pos += plen
        pid &= 0xbfff  # drop the "must understand" bit
        try:
            _apply(ann, pid, val, pe)
        except (struct.error, ValueError, UnicodeDecodeError):
            continue
    return ann


def _inline_qos(data, pos, end, e):
    dispose = False
    while pos + 4 <= end:
        pid, plen = struct.unpack_from(e + 'HH', data, pos)
        pos += 4
        if pid == PID_SENTINEL:
            return pos, dispose
        if pid == 0x0071 and plen >= 4:   # PID_STATUS_INFO (big-endian flags)
            dispose = bool(data[pos + 3] & 0x03)
        pos += plen
    return None, dispose


def _string(val, e):
    (n,) = struct.unpack_from(e + 'I', val, 0)
    return val[4:4 + n].rstrip(b'\0').decode('utf-8', 'replace')


def _apply(ann, pid, val, e):
    if pid == PID_PARTICIPANT_GUID and len(val) >= 12:
        ann['prefix'] = val[:12].hex()
    elif pid == PID_DOMAIN_ID and len(val) >= 4:
        ann['domain'] = struct.unpack_from(e + 'I', val, 0)[0]
    elif pid == PID_PARTICIPANT_LEASE_DURATION and len(val) >= 8:
        sec, frac = struct.unpack_from(e + 'iI', val, 0)
        ann['lease_s'] = sec + frac / 2 ** 32
    elif pid in (PID_DEFAULT_UNICAST_LOCATOR, PID_METATRAFFIC_UNICAST_LOCATOR) and len(val) >= 24:
        kind, port = struct.unpack_from(e + 'iI', val, 0)
        if kind == LOCATOR_UDPV4:
            ip = socket.inet_ntoa(val[20:24])
        elif kind == LOCATOR_UDPV6:
            ip = socket.inet_ntop(socket.AF_INET6, val[8:24])
        else:
            ip = None
        loc = (ip, port, kind)
        if loc not in ann['locators']:
            ann['locators'].append(loc)
    elif pid == PID_ENTITY_NAME:
        ann['name'] = _string(val, e)
    elif pid == PID_USER_DATA:
        (n,) = struct.unpack_from(e + 'I', val, 0)
        ud = val[4:4 + n].decode('utf-8', 'replace')
        ann['user_data'] = ud
        ann['ros'] = 'enclave=' in ud or 'securitycontext=' in ud
    elif pid == PID_PROPERTY_LIST:
        ann['properties'].update(_properties(val, e))
    elif pid == PID_VENDOR_PRODUCT and len(val) > 8:
        text = val.split(b'\0')
        words = [t.decode('utf-8', 'replace') for t in text if len(t) > 3 and b'/' in t]
        if words:
            ann['product'] = words[0].lstrip(',').strip()


def _properties(val, e):
    out = {}
    (n,) = struct.unpack_from(e + 'I', val, 0)
    pos = 4
    for _ in range(min(n, 64)):
        name, pos = _cdr_string(val, pos, e)
        value, pos = _cdr_string(val, pos, e)
        if name is None or value is None:
            break
        out[name] = value
    return out


def _cdr_string(val, pos, e):
    pos = (pos + 3) & ~3
    if pos + 4 > len(val):
        return None, pos
    (n,) = struct.unpack_from(e + 'I', val, pos)
    pos += 4
    if n > 4096 or pos + n > len(val):
        return None, pos
    return val[pos:pos + n].rstrip(b'\0').decode('utf-8', 'replace'), pos + n


# ---------------------------------------------------------------- probing --

def new_prefix():
    # vendor 0x01ff (unregistered) + 10 random bytes: never collides with real vendors
    return b'\x01\xff' + os.urandom(10)


def _param(pid, value):
    pad = (-len(value)) % 4
    return struct.pack('<HH', pid, len(value) + pad) + value + b'\0' * pad


def _locator(ip, port):
    return struct.pack('<iI', LOCATOR_UDPV4, port) + b'\0' * 12 + socket.inet_aton(ip)


def build_announcement(prefix, domain, unicast_ips, port, name='robot-netscan', lease_s=10,
                       vendor=b'\x01\xff'):
    """
    Build a minimal SPDP announcement.

    Other participants answer a new participant by sending it their own announcement,
    so this makes quiet participants (Cyclone DDS re-announces only every 30 s) show
    up at once. It declares no topics, so nothing else is exchanged; after `lease_s`
    seconds without renewal every participant forgets it.
    """
    payload = b'\x00\x03\x00\x00'  # PL_CDR_LE
    payload += _param(PID_PROTOCOL_VERSION, b'\x02\x03\x00\x00')
    payload += _param(PID_VENDORID, vendor + b'\x00\x00')
    payload += _param(PID_PARTICIPANT_GUID, prefix + ENTITYID_PARTICIPANT)
    payload += _param(PID_DOMAIN_ID, struct.pack('<I', domain))
    for ip in unicast_ips:
        payload += _param(PID_METATRAFFIC_UNICAST_LOCATOR, _locator(ip, port))
        payload += _param(PID_DEFAULT_UNICAST_LOCATOR, _locator(ip, port))
    payload += _param(PID_PARTICIPANT_LEASE_DURATION, struct.pack('<iI', int(lease_s), 0))
    payload += _param(PID_BUILTIN_ENDPOINT_SET, struct.pack('<I', 0x3))  # SPDP only
    encoded = name.encode() + b'\0'
    payload += _param(PID_ENTITY_NAME, struct.pack('<I', len(encoded)) + encoded)
    payload += struct.pack('<HH', PID_SENTINEL, 0)
    data = struct.pack('<HH', 0, 16) + ENTITYID_SPDP_READER + ENTITYID_SPDP_WRITER
    data += struct.pack('<iI', 0, 1) + payload
    header = b'RTPS\x02\x03' + vendor + prefix
    return header + bytes([0x15, 0x05]) + struct.pack('<H', len(data)) + data
