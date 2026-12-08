#!/bin/bash
# usage: dev-server.sh start|stop [workdir] [port]   (test server with mock providers; pid file based)
ACT=$1; W=${2:-/tmp/cs-it}; PORT=${3:-18090}
ROOT=/home/claude/work/cyber-suite
if [ "$ACT" = start ]; then
  [ -f $W/pid ] && kill $(cat $W/pid) 2>/dev/null; sleep 0.5
  rm -rf $W/data $W/config.json $W/reports; mkdir -p $W
  [ -n "$CS_CONFIG" ] && echo "$CS_CONFIG" > $W/config.json
  nohup /home/claude/pwsh/pwsh -NoProfile -File $ROOT/backend/server.ps1 -Port $PORT -DataDir $W/data -ConfigPath $W/config.json -ReportsDir $W/reports -TestHook $ROOT/tests/mock-providers.ps1 > $W/out.log 2>&1 &
  echo $! > $W/pid
  for i in $(seq 1 40); do curl -s -m 1 http://localhost:$PORT/api/session >/dev/null && break; sleep 0.5; done
else
  [ -f $W/pid ] && kill $(cat $W/pid) 2>/dev/null; rm -f $W/pid
fi
