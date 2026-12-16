#!/bin/sh
# Before sluice is removed: dpkg runs it as `remove`, rpm as `0`, and pacman, which runs it only for
# a removal, as `<old version>`, which starts with a digit; an upgrade's `upgrade` or `1` stops
# nothing. It disables and stops the unit.
set -e
case "$1" in
  remove | 0 | [0-9]*-*) ;;
  *) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl disable --now sluice.service
fi
