#!/bin/sh
# After sluice is removed or replaced by an upgrade: systemd forgets the unit that went.
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
fi
