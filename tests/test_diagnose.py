from robot_netscan import diagnose

IF = [{'name': 'eth0', 'ip': '192.168.1.20', 'prefixlen': 24, 'kind': 'lan', 'up': True,
       'multicast': True}]


class Iface(dict):
    def network(self):
        import ipaddress
        return ipaddress.ip_network('%s/%d' % (self['ip'], self['prefixlen']), strict=False)


IFACES = [Iface(i) for i in IF]


def part(prefix, domain, src, ros=True, ips=None, host=None, via=('mcast',), vendor='Fast DDS'):
    vid = {'Fast DDS': 0x010f, 'Cyclone DDS': 0x0110}.get(vendor, 0x01fe)
    p = {'prefix': prefix, 'domain': domain, 'source_ips': [src], 'ros': ros, 'vendor': vendor,
         'vendor_id': vid,
         'ips': ips if ips is not None else [src], 'via': list(via)}
    if host:
        p['hostname'] = host
    return p


def run(parts, env=None, hints=None):
    scan = {'participants': parts, 'seconds': 8, 'domains_listened': 233}
    return diagnose.diagnose(scan, IFACES, env or {}, hints or {})


def titles(fs):
    return ' | '.join(f['title'] for f in fs)


def test_domain_mismatch_tells_you_what_to_export():
    fs = run([part('a', 42, '192.168.1.30', host='robot')], env={'ROS_DISTRO': 'jazzy'})
    f = fs[0]
    assert f['level'] == 'problem' and 'domain 0' in f['title'] and f['fix'] == \
        'export ROS_DOMAIN_ID=42'


def test_same_domain_is_ok():
    fs = run([part('a', 42, '192.168.1.30', host='robot')],
             env={'ROS_DISTRO': 'jazzy', 'ROS_DOMAIN_ID': '42'})
    assert any(f['level'] == 'ok' and 'robot' in f['title'] for f in fs)
    assert not any(f['level'] == 'problem' for f in fs)


def test_nothing_found():
    fs = run([], env={'ROS_DISTRO': 'jazzy'}, hints={'wsl': True})
    assert fs[0]['level'] == 'problem' and 'WSL2' in fs[0]['detail']
    assert any('WSL2' in f['title'] for f in fs)


def test_unreachable_locators_docker_bridge():
    fs = run([part('a', 0, '192.168.1.30', ips=['172.17.0.2'], host='robot')],
             env={'ROS_DISTRO': 'jazzy'})
    assert any('cannot reach' in f['title'] and '--network host' in f['fix'] for f in fs)


def test_localhost_only_processes_and_env():
    fs = run([part('a', 0, '127.0.0.1', via=('localhost',))],
             env={'ROS_DISTRO': 'jazzy', 'ROS_AUTOMATIC_DISCOVERY_RANGE': 'LOCALHOST'})
    t = titles(fs)
    assert 'only talk to this machine' in t and 'only discovers this machine' in t


def test_duplicate_hostnames_and_vendor_mix():
    fs = run([part('a', 3, '192.168.1.30', host='raspberrypi'),
              part('b', 3, '192.168.1.31', host='raspberrypi', vendor='Cyclone DDS')])
    t = titles(fs)
    assert 'Several machines are called raspberrypi' in t and 'mixes DDS' in t


def test_non_ros_participants_are_not_counted_as_ros_domains():
    fs = run([part('a', 5, '192.168.1.30', ros=False)], env={'ROS_DISTRO': 'jazzy'})
    assert not any('You are on domain' in f['title'] for f in fs)


def test_unknown_vendor_is_not_a_middleware_mix():
    fs = run([part('a', 3, '192.168.1.30'), part('b', 3, '192.168.1.30', vendor='odd')])
    assert 'mixes DDS' not in titles(fs)
