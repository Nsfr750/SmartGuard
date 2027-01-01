#!/bin/sh
export PATH=/usr/local/bin:/usr/builtin/bin:/usr/builtin/sbin:/usr/sbin:/usr/bin:/sbin:/bin
APP=/usr/local/AppCentral/smartguard
PID=/var/run/smartguard.pid
stop() { [ -f $PID ] && kill "$(cat $PID)" 2>/dev/null; rm -f $PID; }
start() { python3 $APP/app/server.py >/tmp/smartguard.log 2>&1 & echo $! >$PID; }
case "$1" in
  start) stop; start ;;
  stop) stop ;;
  restart|reload) stop; sleep 1; start ;;
esac
exit 0
