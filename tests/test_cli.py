import json
import socket
import threading
import time

import pytest

from robot_netscan import cli, rtps
from robot_netscan.netinfo import interfaces
from robot_netscan.scan import Scanner


def test_cli_json_runs(capsys):
    assert cli.main(['--passive', '-s', '0.3', '-d', '200', '--json', '--no-nodes']) == 0
    data = json.loads(capsys.readouterr().out)
    assert data['scan']['domains_listened'] >= 0 and 'findings' in data


def test_cli_text_and_markdown(capsys):
    cli.main(['--passive', '-s', '0.2', '-d', '201', '--no-nodes'])
    assert 'ROS 2 network scan' in capsys.readouterr().out
    cli.main(['--passive', '-s', '0.2', '-d', '201', '--no-nodes', '--markdown'])
    assert capsys.readouterr().out.startswith('# ROS 2 network scan')


def test_scanner_hears_an_announcement_on_this_machine():
    lan = [i for i in interfaces() if i['kind'] != 'loopback' and i.get('multicast', True)]
    if not lan:
        return   # no multicast-capable interface (some sandboxes)
    domain = 177
    scanner = Scanner(domains=str(domain), probe=False)
    result = {}
    t = threading.Thread(target=lambda: result.update(scanner.run(2.0)))
    t.start()
    time.sleep(0.5)
    prefix = rtps.new_prefix()
    msg = rtps.build_announcement(prefix, domain, [lan[0]['ip']], 40000, name='test-peer',
                                  vendor=b'\x01\x10')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(lan[0]['ip']))
    try:
        for _ in range(3):
            s.sendto(msg, (rtps.SPDP_GROUP, rtps.spdp_port(domain)))
            time.sleep(0.2)
    except OSError as e:            # no multicast route here (macOS CI runners)
        t.join()
        pytest.skip('cannot send multicast on this machine: %s' % e)
    t.join()
    found = [p for p in result['participants'] if p['prefix'] == prefix.hex()]
    assert found and found[0]['domain'] == domain and found[0]['name'] == 'test-peer'
