# Robot Netscan

> "My laptop can't see the robot's topics." I've lost more evenings to that sentence than to any real bug. Wrong `ROS_DOMAIN_ID`, a container on the wrong network, Wi-Fi that silently drops multicast, a teammate on a different RMW... and `ros2 topic list` just shows nothing. So this tool listens to the whole network and tells you what is there and why you can't see it.

**See every ROS 2 / DDS participant on your network, on every domain, and why machines can't see each other.**

```text
$ robot-netscan
ROS 2 network scan  ·  8 s, 233 domains  ·  from laptop (192.168.1.20 wlan0)
Your shell: ROS_DOMAIN_ID=0 (default)  RMW=default  ROS jazzy

DOMAIN 7  ·  1 machine  ·  1 participant
  sim-pc                 192.168.1.34     Fast DDS                 1 process  user dev  /sim

DOMAIN 42  ·  3 machines  ·  4 participants
  robot-a                192.168.1.50     Fast DDS                 2 processes  user root  /camera, /driver
  robot-a                192.168.1.51     Fast DDS                 1 process  user root  /clone
  robot-b                192.168.1.52     Cyclone DDS              1 process  /planner

FINDINGS
✖ You are on domain 0, but ROS 2 is running on domain 7, 42
    ROS_DOMAIN_ID=0 (the default) here. Nodes on other domains are invisible to you: domain 7 on sim-pc; domain 42 on robot-a, robot-b.
    fix: export ROS_DOMAIN_ID=42
▲ Several machines are called robot-a
    Seen from 192.168.1.50, 192.168.1.51. Cloned SD cards often keep the same hostname, which makes logs and tools confusing.
    fix: Give each machine its own hostname (sudo hostnamectl set-hostname ...).
● Domain 42 mixes DDS implementations: Cyclone DDS, Fast DDS
    Different RMW implementations interoperate for common cases, but QoS defaults, large messages and services can behave differently.
    fix: Prefer one RMW_IMPLEMENTATION across the robot and your laptop.
```

## Try it in 30 seconds

No ROS needed, no dependencies, no configuration. Python 3.8+ on Linux or macOS:

```bash
git clone https://github.com/PhysicalFleet/robot_netscan.git
cd robot_netscan
python3 -m robot_netscan
```

Or run it without cloning:

```bash
uvx --from git+https://github.com/PhysicalFleet/robot_netscan robot-netscan
```

Run it on the machine that can't see the robot. If ROS 2 is sourced in that shell, it also compares the network with *your* settings and shows ROS node names under each process.

## What it tells you

| Situation | What you see |
|---|---|
| **Wrong domain** | `You are on domain 0, but ROS 2 is running on domain 42` · fix: `export ROS_DOMAIN_ID=42` |
| **Nothing found** | The likely causes for your setup: Wi-Fi client isolation, VPN, firewall, WSL2 NAT, container networking, discovery server |
| **Container on a bridge network** | `A process on robot advertises addresses this machine cannot reach (172.17.0.2)`: discovery works one way, data never flows |
| **Localhost-only processes** | Processes started with `ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST` / `ROS_LOCALHOST_ONLY=1`, which no other machine can see |
| **Your own shell is limited** | Your environment only discovers this machine, or uses Zenoh while the robot uses DDS |
| **Mixed middleware** | Fast DDS and Cyclone DDS on the same domain |
| **Same hostname twice** | Cloned SD cards that make logs confusing |
| **Where you run** | WSL2 (multicast blocked), containers, VPN interfaces, an active firewall with the exact ports to open |
| **Discovery server** | Fast DDS discovery servers and clients on a domain, and the variable to set |

For each machine it shows the IP address, hostname, DDS implementation, number of processes, user and, when ROS 2 is sourced, the ROS node names.

## Check two machines with `hello`

```bash
robot-netscan hello      # run on both machines at the same time
```

```text
  heard robot (192.168.1.50) by multicast
  robot (192.168.1.50) answered: round trip 3.1 ms

✔ robot (192.168.1.50): multicast ok, unicast ok, 3.1 ms
```

Each side multicasts a small beacon next to the DDS discovery port and answers the beacons it hears. If nothing is heard, multicast between the two machines is blocked, and DDS discovery will fail the same way.

## Options

```bash
robot-netscan -v                 # list every process: node names, pid, user, addresses
robot-netscan -d 0-101           # only some domains (default: all, 0-232)
robot-netscan -s 15              # listen longer (default 8 s)
robot-netscan --passive          # only listen; never announce ourselves
robot-netscan --markdown         # paste into an issue or chat
robot-netscan --json             # for scripts
robot-netscan --fail-on-problem  # exit 1 on a problem (CI, provisioning scripts)
```

Installed with `pip` into a ROS 2 Python environment, it is also available as `ros2 netscan`.

## How it works

- **Listening.** Every DDS participant (each ROS 2 process) multicasts a small discovery announcement on its domain's discovery port (7400 + 250 × domain). Robot Netscan joins that group on every domain at once and reads the announcements: GUID, vendor, unicast addresses, and the host, user and process that Fast DDS and Cyclone DDS include. Its sockets are bound to the multicast group, so they only receive copies: it never takes a packet meant for a process on your machine.
- **Asking.** Cyclone DDS re-announces only every 30 s. To find everyone within seconds, Robot Netscan announces a minimal participant of its own on each domain; existing participants answer a newcomer immediately. That participant declares no topics, so nothing else is exchanged, and every participant forgets it after 10 s. `--passive` turns this off.
- **Node names.** When ROS 2 is sourced, a short-lived helper joins each active domain, reads the ROS graph, and matches each node to its process through the DDS ids of its endpoints.
- **Read-only.** It never publishes or subscribes to the robot's topics and never changes any setting.

Zenoh (`rmw_zenoh`) does not use DDS discovery. Robot Netscan tells you when a Zenoh router runs on the machine, but Zenoh nodes are not listed.

## Contributing

Issues and pull requests are welcome. Run the tests with `python3 -m pytest`. The scanner has no runtime dependencies; please keep it that way.

## License and maintainers

Apache-2.0. Developed and maintained by [PhysicalFleet](https://physicalfleet.io/).

PhysicalFleet builds infrastructure to deploy, monitor and update fleets of robots in production. Robot Netscan is our free, standalone tool for development: no account, nothing leaves your network.

When you need more than one robot on your desk, [PhysicalFleet](https://physicalfleet.io/) is the complete platform for intelligent robots from development to production: teleoperation, fleet management, ROS and model monitoring, OTA updates and remote debugging. It has a free plan for prototyping on up to 3 devices.
