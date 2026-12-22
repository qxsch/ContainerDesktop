#!/bin/sh
# One IKE supervisor per VNet. gateway.py owns the per-interface routes and rules.
#
# Behind a corporate NAT that picks the public address of every new connection from a pool, Azure
# only answers the connections that leave from the address in the local network gateway. When
# Azure does not answer at all, charon therefore starts over from a new local port (a new
# connection for the NAT) up to CD_RETRIES times, and then gives up. Azure answering without
# accepting the tunnel is not retried. The engine reads the progress from $STATE.
set -u

STATE=/run/cd-s2s.state
RETRIES=${CD_RETRIES:-3}
# Seconds without any answer before a connection counts as rejected, and the extra patience for
# a tunnel that was up and lost its connection (an outage is not a rejection).
WAIT=${CD_ANSWER_WAIT:-8}
OUTAGE=${CD_OUTAGE_WAIT:-180}
# Seconds that Azure may answer without the tunnel coming up.
STUCK=${CD_STUCK_AFTER:-30}
ATTEMPTS=$((RETRIES + 1))

# A stopped tunnel leaves nothing behind, but a killed one might.
rm -f "$STATE" "$STATE.new"
log() { echo "cd-s2s: $*"; }

CHARON=""
attempt=1
phase=""
shown=""

# Tells the engine where the tunnel is: waiting, answered, up, stuck or failed.
publish() {
  phase=$1
  [ "$shown" = "$phase:$attempt" ] && return 0
  shown="$phase:$attempt"
  printf 'state phase=%s attempt=%s attempts=%s\n' "$phase" "$attempt" "$ATTEMPTS" > "$STATE.new" && mv -f "$STATE.new" "$STATE"
}

alive() {
  [ -n "$CHARON" ] && kill -0 "$CHARON" 2>/dev/null && ! grep -q '^State:[[:space:]]*Z' "/proc/$CHARON/status" 2>/dev/null
}

stop_charon() {
  if [ -n "$CHARON" ]; then
    kill "$CHARON" 2>/dev/null
    wait "$CHARON" 2>/dev/null
    CHARON=""
  fi
  rm -f /var/run/charon.pid /var/run/charon.vici /var/run/charon.ctl /var/run/charon.enfy /var/run/charon.lkp
}

stop() {
  log "stopping"
  stop_charon
  rm -f "$STATE"
  exit 0
}
trap stop TERM INT

# A random local port that nothing listens on. Every port is a new connection for the NAT.
free_port() {
  n=0
  while [ $n -lt 30 ]; do
    p=$(( $(od -An -N2 -tu2 /dev/urandom) % 20000 + 30000 ))
    if [ -z "$(ss -Huan "sport = :$p" 2>/dev/null)" ]; then
      echo "$p"
      return 0
    fi
    n=$((n + 1))
  done
  echo 4500
}

# charon talks to Azure from its NAT-T port (the connections use remote_port 4500).
start_charon() {
  printf 'charon {\n  port = 0\n  port_nat_t = %s\n  install_routes = no\n}\n' "$1" > /etc/strongswan.d/zzz-local-port.conf
  # Line-buffered, so that `docker logs` shows what charon does as it happens.
  stdbuf -oL /usr/lib/ipsec/charon &
  CHARON=$!
  i=0
  until swanctl --stats >/dev/null 2>&1; do
    i=$((i + 1))
    if [ $i -gt 50 ] || ! alive; then break; fi
    sleep 0.2
  done
  swanctl --load-all --noprompt
}

# Sets $seen: UP (a child SA exists), HEARD (Azure answers, but there is no tunnel yet), SILENT
# (only first messages that nobody answered) or NONE (no IKE security association at all).
observe() {
  out=$(swanctl --list-sas --raw 2>/dev/null) || { seen=NONE; return 0; }
  case $out in
    *"state=INSTALLED"*) seen=UP; return 0 ;;
  esac
  total=$(printf '%s\n' "$out" | grep -c '^list-sa event {')
  silent=$(printf '%s\n' "$out" | grep -c '^list-sa event {.*responder-spi=0000000000000000')
  if [ "$total" -eq 0 ]; then
    seen=NONE
  elif [ "$silent" -eq "$total" ]; then
    seen=SILENT
  else
    seen=HEARD
  fi
}

# Starts charon from a new local port.
begin() {
  port=$(free_port)
  log "attempt $attempt of $ATTEMPTS: connecting from local port $port"
  start_charon "$port"
  silent_since=0
  quiet_since=$(date +%s)
  publish waiting
}

give_up() {
  log "Azure did not answer after $RETRIES retries: giving up. Restart the tunnel to try again."
  stop_charon
  publish failed
  while :; do
    sleep 15 &
    wait $!
  done
}

modprobe tun 2>/dev/null || true
if [ ! -c /dev/net/tun ]; then
  mkdir -p /dev/net && mknod /dev/net/tun c 10 200
fi

umask 077
cp /data/swanctl.conf /etc/swanctl/conf.d/container-desktop.conf || exit 1

# Docker may start the container before the network is there (at boot).
i=0
while [ $i -lt 60 ] && [ -z "$(ip route show default 2>/dev/null)" ]; do
  sleep 1
  i=$((i + 1))
done

was_up=0
window=$WAIT
tick=0
begin

while :; do
  sleep 1 &
  wait $!
  if ! alive; then
    log "charon exited"
    exit 1
  fi
  tick=$((tick + 1))
  now=$(date +%s)
  observe

  if [ "$seen" = UP ]; then
    if [ $was_up -eq 0 ]; then
      log "the tunnel is up (after $((attempt - 1)) retries)"
    fi
    was_up=1
    silent_since=0
    publish up
    continue
  fi
  if [ $was_up -eq 1 ]; then
    # The connection the tunnel used before is the best bet, so charon keeps trying it for a
    # while before the NAT is asked for another address.
    log "the tunnel went down"
    was_up=0
    attempt=1
    window=$((WAIT + OUTAGE))
    silent_since=0
    quiet_since=$now
    publish waiting
  fi

  case $seen in
    SILENT)
      publish waiting
      quiet_since=$now
      [ "$silent_since" -eq 0 ] && silent_since=$now
      if [ $((now - silent_since)) -ge "$window" ]; then
        if [ "$attempt" -ge "$ATTEMPTS" ]; then
          give_up
        fi
        attempt=$((attempt + 1))
        log "Azure did not answer within $window s. The NAT may send this connection from another address than the local network gateway has: starting over (retry $((attempt - 1)) of $RETRIES)"
        stop_charon
        window=$WAIT
        begin
      fi
      ;;
    *)
      silent_since=0
      if [ $((now - quiet_since)) -ge "$STUCK" ]; then
        publish stuck
      elif [ "$seen" = HEARD ]; then
        publish answered
      fi
      ;;
  esac
done
