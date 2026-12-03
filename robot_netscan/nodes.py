# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""
ROS node names per DDS participant, when ROS 2 is installed where the scan runs.

For each domain with ROS 2 participants, a short-lived helper process joins that
domain, reads the graph, and reports which node belongs to which participant (by the
participant part of each endpoint's DDS id). It publishes and subscribes nothing.
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

_HELPER = r'''
import json, sys, time
import rclpy
rclpy.init()
node = rclpy.create_node('_robot_netscan_%d' % __import__('os').getpid())
end, last, stable = time.time() + float(sys.argv[1]), None, 0
while time.time() < end:
    rclpy.spin_once(node, timeout_sec=0.2)
    sig = len(node.get_node_names_and_namespaces())
    stable = stable + 1 if sig == last else 0
    last = sig
    if stable >= 6 and sig:
        break
out = {}
for topic, _ in node.get_topic_names_and_types():
    for getter in (node.get_publishers_info_by_topic, node.get_subscriptions_info_by_topic):
        try:
            infos = getter(topic)
        except Exception:
            continue
        for i in infos:
            prefix = bytes(i.endpoint_gid)[:12].hex()
            ns = i.node_namespace
            full = (ns.rstrip('/') + '/' + i.node_name) if ns != '/' else '/' + i.node_name
            if i.node_name.startswith('_robot_netscan_') or '_NODE_NAME_UNKNOWN_' in full:
                continue
            out.setdefault(prefix, set()).add(full)
print(json.dumps({k: sorted(v) for k, v in out.items()}))
'''


def available():
    try:
        import rclpy  # noqa: F401
        return True
    except ImportError:
        return False


def _one(domain, seconds):
    env = dict(os.environ, ROS_DOMAIN_ID=str(domain))
    env.pop('ROS_LOCALHOST_ONLY', None)
    env['ROS_AUTOMATIC_DISCOVERY_RANGE'] = 'SUBNET'
    try:
        r = subprocess.run([sys.executable, '-c', _HELPER, str(seconds)], env=env,
                           capture_output=True, text=True, timeout=seconds + 10)
        return domain, json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except (subprocess.SubprocessError, ValueError, IndexError, OSError):
        return domain, {}


def node_names(domains, seconds=4.0):
    """{domain: {participant_prefix_hex: [node names]}} for the given domains."""
    domains = list(domains)[:16]
    if not domains:
        return {}
    with ThreadPoolExecutor(max_workers=min(8, len(domains))) as ex:
        return dict(ex.map(lambda d: _one(d, seconds), domains))
