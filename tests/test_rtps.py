import os

from robot_netscan import rtps

FIX = os.path.join(os.path.dirname(__file__), 'fixtures')


def load(name):
    with open(os.path.join(FIX, name), 'rb') as f:
        return f.read()


def test_fastdds_announcement():
    a = rtps.parse(load('spdp_fastdds_jazzy.bin'))
    assert a['vendor'] == 'Fast DDS' and a['vendor_id'] == 0x010f
    assert a['ros'] is True and a['user_data'].startswith('enclave=')
    assert a['properties']['fastdds.physical_data.user'] == 'root'
    assert a['properties']['fastdds.physical_data.process'].isdigit()
    assert any(kind == rtps.LOCATOR_UDPV4 for _, _, kind in a['locators'])
    assert len(a['prefix']) == 24 and a['lease_s'] > 0


def test_cyclone_announcement():
    a = rtps.parse(load('spdp_cyclone_jazzy.bin'))
    assert a['vendor'] == 'Cyclone DDS'
    assert a['domain'] == 12
    assert a['properties']['__ProcessName'] == 'python3'
    assert a['properties']['__Pid'].isdigit()
    assert a['product'].count('/') >= 2 and a['ros'] is True


def test_build_then_parse_roundtrip():
    prefix = rtps.new_prefix()
    msg = rtps.build_announcement(prefix, 42, ['192.168.1.5', '127.0.0.1'], 54321, name='x')
    a = rtps.parse(msg)
    assert a['prefix'] == prefix.hex() and a['domain'] == 42 and a['name'] == 'x'
    assert ('192.168.1.5', 54321, rtps.LOCATOR_UDPV4) in a['locators']
    assert a['lease_s'] == 10 and not a.get('ros')


def test_garbage_and_truncation():
    assert rtps.parse(b'') is None
    assert rtps.parse(b'XXXX' + b'\0' * 50) is None
    raw = load('spdp_fastdds_jazzy.bin')
    for cut in (10, 25, 40, 100, 300, len(raw) - 3):
        rtps.parse(raw[:cut])     # never raises


def test_ports():
    assert rtps.spdp_port(0) == 7400 and rtps.spdp_port(42) == 17900
    assert rtps.domain_of_port(17900) == 42 and rtps.domain_of_port(17901) is None
    assert rtps.unicast_discovery_port(0, 1) == 7412
