# Copyright 2026 The Robot Netscan Authors
# SPDX-License-Identifier: Apache-2.0
"""`ros2 netscan`, available when robot-netscan is installed into a ROS 2 Python environment."""

from ros2cli.command import CommandExtension


class NetscanCommand(CommandExtension):
    """See every ROS 2 / DDS participant on the network, on every domain."""

    def add_arguments(self, parser, cli_name):
        parser.add_argument('args', nargs='*', help='robot-netscan arguments, e.g. hello, -v')

    def main(self, *, parser, args):
        from .cli import main
        return main(args.args)
