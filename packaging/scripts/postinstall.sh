#!/bin/sh
# After sluice is installed or upgraded: dpkg runs it as `configure <old version>`, the old version
# empty on an install; rpm as `1` on an install and `2` or more on an upgrade; pacman as
# post_install `<new version>` and post_upgrade `<new version> <old version>`. It makes the system
# user and, on an upgrade, restarts the unit if it runs. An install enables and starts nothing: the
# operator, or the caller's package, does.
set -e
systemd-sysusers /usr/lib/sysusers.d/sluice.conf
upgrade=
case "$1" in
  configure) [ -n "$2" ] && upgrade=1 ;;
  [0-9]*-*) [ -n "$2" ] && upgrade=1 ;;
  [2-9] | [1-9][0-9]*) upgrade=1 ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if [ -n "$upgrade" ]; then
    systemctl try-restart sluice.service
  fi
fi
