#!/bin/bash
# Run one scenario in User-Mode Linux with a virtual clock.
#   UML=path/to/linux KO=path/to/tcp_tide.ko ./run.sh FLOWS RATE RTT LOSS BUF_BDP SECS [VAR=value...]
#   ./run.sh tide@0 100 50 loss_5% 1 20
# LOSS is a netem loss argument with "_" for " ", or 0. Optional settings:
#   SKIP=s            leave the first seconds out of the average (default 5)
#   JITTER=, EXTRA=   more netem arguments for the data direction
#   RLOSS=            loss for the ACK direction
#   CHANGE=t:rate:loss/...   new conditions at time t; loss_100% is an outage
#   POLICE=bytes      token bucket without a queue instead of a buffer
#   AQM=fq_codel[_ecn]       instead of a drop-tail buffer
#   BYTES=n           measure the time of n-byte transfers, not a bulk flow
#   RM=, WM=          largest receive and send buffer in MB. Without them there is
#                     no limit; most real clients have RM=6
#   SLOT=min:max      the last hop delivers in batches that many ms apart, like
#                     Wi-Fi and mobile networks
#   VARY=seed:loss:delay:low   the path changes all the time: loss up to about
#                     that many %, up to that many ms more, capacity between that
#                     many % and all of RATE
#   MODARGS=extra=0   module parameters, with "+" for " "
#   NOTS=1            no TCP timestamps
#   DEBUG=1           together with LOG=file outside: write every round to file
here=$(cd "$(dirname "$0")" && pwd)
flows=$1 rate=$2 rtt=$3 loss=$4 bdp=$5 secs=$6; shift 6
: "${UML:?path of a UML kernel}" "${KO:?path of tcp_tide.ko}"
FLOW=${FLOW:-$here/flow}
out=$(mktemp /tmp/tide-XXXXXX)
buf=$(awk "BEGIN{b=$rate*1e6*$rtt/1e3/8/1514*$bdp; print int(b<10?10:b)}")
[ "$loss" = 0 ] && loss=
timeout ${LIMIT:-300} "$UML" mem=${MEM:-3G} root=/dev/root rootfstype=hostfs rootflags=/ rw \
	init="$here/init.sh" time-travel=inf-cpu con=null con0=null,fd:1 quiet loglevel=1 log_buf_len=16M \
	OUT=$out KO="$KO" FLOW="$FLOW" FLOWS=$flows RATE=$rate RTT=$rtt LOSS=$loss BUF=$buf SECS=$secs \
	SKIP=${SKIP:-5} "$@" >$out.con 2>&1 </dev/null
echo "== $flows ${rate}Mbps ${rtt}ms loss=${loss:-0} buf=${bdp}BDP $*"
grep -v '^done' $out
grep -q '^done' $out || { echo "FAILED"; tail -5 $out.con; }
[ -n "$LOG" ] && mv $out.log "$LOG" 2>/dev/null
rm -f $out $out.con $out.log $out.path
