# Changelog

## 0.1.0 (2026-12-03)

- First release.
- Scan every ROS 2 domain (0-232) for DDS participants: host, IP, vendor, process, user, and ROS node names when ROS 2 is sourced.
- Findings with fixes: wrong domain, nothing found, containers on bridge networks, localhost-only processes, limited discovery in your own shell, mixed middleware, duplicate hostnames, WSL2, VPNs, firewalls, discovery servers, Zenoh.
- `hello`: two-machine multicast and unicast check.
- Text, Markdown and JSON output; `--fail-on-problem` for scripts; `ros2 netscan` when installed into a ROS 2 environment.
- No runtime dependencies; Python 3.8+ on Linux and macOS.
