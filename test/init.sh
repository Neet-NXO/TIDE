#!/bin/bash
# Runs as PID 1 inside User-Mode Linux. Settings come in through the kernel
# command line as environment variables, see run.sh.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc; mount -t sysfs sys /sys
mount -t tmpfs tmpfs /run
exec >"$OUT" 2>&1
insmod "$KO" ${DEBUG:+dyndbg=+p} ${MODARGS//+/ } || echo "insmod failed"

ns() { local n=$1; shift; ip netns exec "$n" "$@"; }
for n in a r1 r2 b; do ip netns add $n; ns $n ip link set lo up; done
link() { # ns1 dev1 addr1 ns2 dev2 addr2
	ip link add $2 netns $1 type veth peer name $5 netns $4
	ns $1 ip addr add $3 dev $2; ns $4 ip addr add $6 dev $5
	for x in "$1 $2" "$4 $5"; do set -- $x
		ns $1 ethtool -K $2 tso off gso off gro off >/dev/null 2>&1
		ns $1 ip link set $2 txqueuelen 10000 up
	done
}
link a a0 10.0.1.1/24 r1 r1a 10.0.1.2/24
link r1 r1b 10.0.2.1/24 r2 r2a 10.0.2.2/24
link r2 r2b 10.0.3.1/24 b b0 10.0.3.2/24
ns r1 sysctl -qw net.ipv4.ip_forward=1; ns r2 sysctl -qw net.ipv4.ip_forward=1
ns a ip route add default via 10.0.1.2; ns r1 ip route add 10.0.3.0/24 via 10.0.2.2
ns r2 ip route add 10.0.1.0/24 via 10.0.2.1; ns b ip route add default via 10.0.3.1
# Room for several BDP of out-of-order data at 1 Gbit/s and 200 ms. With less the
# receiver throws away data it has already SACKed, and that is all we would see.
sysctl -qw net.ipv4.tcp_mem="400000 500000 600000"
for n in a b; do
	ns $n sysctl -qw net.ipv4.tcp_rmem="4096 ${RMEM:-4000000} 1000000000" \
		net.ipv4.tcp_wmem="4096 1000000 1000000000" net.ipv4.tcp_no_metrics_save=1
done
# But that is not what real machines have.
[ -n "$RM" ] && ns b sysctl -qw net.ipv4.tcp_rmem="4096 131072 $((RM << 20))"
[ -n "$WM" ] && ns a sysctl -qw net.ipv4.tcp_wmem="4096 16384 $((WM << 20))"
[ -n "$NOTS" ] && ns a sysctl -qw net.ipv4.tcp_timestamps=0
# Resolve all neighbours now and keep them: a lost ARP reply is not the subject.
for x in "a 10.0.1.2" "r1 10.0.1.1" "r1 10.0.2.2" "r2 10.0.2.1" "r2 10.0.3.2" "b 10.0.3.1"; do
	set -- $x
	ns $1 bash -c "echo > /dev/udp/$2/9"; sleep 0.1
	ns $1 ip neigh show $2 | while read -r _ _ dev _ mac _; do
		ns $1 ip neigh replace $2 dev $dev lladdr $mac nud permanent; done
done
half=$(awk "BEGIN{print $RTT/2}")
# r1: the bottleneck, nothing but a rate and a drop-tail buffer
# r2: propagation delay and random loss, after the bottleneck
if [ -n "$AQM" ]; then	# e.g. AQM=fq_codel or AQM=fq_codel_ecn
	ns r1 tc qdisc add dev r1b root handle 1: tbf rate ${RATE}mbit burst 32kb latency 1s
	ns r1 tc qdisc add dev r1b parent 1:1 ${AQM//_ecn/} $([[ $AQM == *_ecn ]] && echo ecn || echo noecn)
	for n in a b; do ns $n sysctl -qw net.ipv4.tcp_ecn=1; done
elif [ -n "$POLICE" ]; then	# POLICE=bytes: token bucket of that depth, no queue
	ns r1 tc qdisc add dev r1b root tbf rate ${RATE}mbit burst $POLICE limit 3100
else
	ns r1 tc qdisc add dev r1b root netem rate ${RATE}mbit limit $BUF
fi
ns r2 tc qdisc add dev r2b root netem delay ${half}ms ${JITTER//_/ } limit 1000000 ${LOSS//_/ } ${EXTRA//_/ }
ns r2 tc qdisc add dev r2a root netem delay ${half}ms limit 1000000 ${RLOSS//_/ }
[ -n "$FQ" ] && ns a tc qdisc add dev a0 root fq
if [ -n "$SLOT" ]; then
	slot="slot ${SLOT%:*}ms ${SLOT#*:}ms"
	ns b ethtool -K b0 gro on
	ns r2 tc qdisc change dev r2b root netem delay ${half}ms ${JITTER//_/ } limit 1000000 ${LOSS//_/ } ${EXTRA//_/ } $slot
	ns r2 tc qdisc change dev r2a root netem delay ${half}ms limit 1000000 ${RLOSS//_/ } $slot
fi
if [ -n "$VARY" ]; then
	# Every 0.2 to 1 s something else. Loss is mostly around a third of the value,
	# with spikes of up to three times as much. The delay does not reorder packets.
	( IFS=: read -r seed loss2 delay2 low <<<"$VARY"
	  awk -v s=$seed -v L=$loss2 -v D=$delay2 -v C=$low -v R=$RATE 'BEGIN {
		srand(s); d = D / 2; c = (100 + C) / 2
		for (t = 0; t < 600; t += w) {
			w = 0.2 + 0.8 * rand()
			l = L / 3 * (0.3 + 1.4 * rand())
			if (rand() < 0.2)
				l = L * (1 + 2 * rand())
			if (l > 60)
				l = 60
			d += (rand() - .5) * D * .8
			d = d < 0 ? 0 : d > D ? D : d
			c += (rand() - .5) * (100 - C) * .8
			c = c < C ? C : c > 100 ? 100 : c
			printf "%.2f %.2f %.1f %.1f\n", w, l, d, R * c / 100
		} }' |
	  while read -r w l d r; do
		ns r2 tc qdisc change dev r2b root netem delay $(awk "BEGIN{print $half+$d}")ms rate 20gbit limit 1000000 loss $l%
		ns r1 tc qdisc change dev r1b root netem rate ${r}mbit limit $BUF
		read -r now _ </proc/uptime
		echo "$now $r $l $d" >>"$OUT.path"
		sleep $w
	  done ) &
fi
read -r began _ </proc/uptime
if [ -n "$CHANGE" ]; then
	# Steps "at:rate:loss", separated by "/", e.g. 5:200:loss_5%/9:1000:
	# A loss of 100% is an outage, in both directions.
	( last=0; IFS=/ read -ra steps <<<"$CHANGE"
	  for step in "${steps[@]}"; do
		IFS=: read -r at rate2 loss2 <<<"$step"
		sleep $(awk "BEGIN{print $at-$last}"); last=$at
		back=$RLOSS; [ "$loss2" = loss_100% ] && back=$loss2
		ns r1 tc qdisc change dev r1b root netem rate ${rate2}mbit limit $BUF
		ns r2 tc qdisc change dev r2b root netem delay ${half}ms ${JITTER//_/ } limit 1000000 ${loss2//_/ }
		ns r2 tc qdisc change dev r2a root netem delay ${half}ms limit 1000000 ${back//_/ }
	  done ) &
fi
port=5001; pids=
for f in ${FLOWS//,/ }; do	# cc@start
	ns b "$FLOW" recv $port &
	sleep 0.01
	ns a "$FLOW" send 10.0.3.2 $port ${f%@*} ${f#*@} $(awk "BEGIN{print $SECS-${f#*@}}") $(awk "BEGIN{print $SKIP-${f#*@}}") $BYTES &
	pids="$pids $!"; port=$((port+1))
done
wait $pids
# What the path could have carried in the time that counts, without headers.
[ -n "$VARY" ] && awk -v a=$began -v from=$SKIP -v to=$SECS '
	function add(until) {
		b = t < a + from ? a + from : t
		e = until > a + to ? a + to : until
		if (e > b)
			sum += (e - b) * r * (1 - l / 100)
	}
	{ add($1); t = $1; r = $2; l = $3 }
	END { add(a + to); printf "capacity: %.1f\n", sum / (to - from) * 1448 / 1514 }' "$OUT.path"
ns r1 tc -s qdisc show dev r1b | grep -oE 'Sent.*dropped [0-9]+' | sed 's/^/bottleneck: /'
ns r2 tc -s qdisc show dev r2b | grep -oE 'Sent.*dropped [0-9]+' | sed 's/^/path: /'
ns a cat /proc/net/netstat | awk '/^TcpExt/{if(!n){n=split($0,k," ")}else{split($0,v," ");for(i=2;i<=n;i++)if(v[i]>0&&k[i]~/Timeout|Spurious|LostRetr|FastRetr|SlowStartR|DSACK|Reneg|Recovery|Undo|Reorder|WinProbe|LossF/)printf "%s=%s ",k[i],v[i]}} END{print ""}' | sed 's/^/counters: /'
sleep 1; rmmod tcp_tide || echo "rmmod failed"
# UML itself has unaligned accesses, enough of them to hide a fault of ours.
dmesg | grep -vE 'ommand line| DEBUG=' | awk '
	/misaligned-access/ && !/tcp_tide/ { skip = 1; next }
	/Call Trace/ && skip { skip = 0; next }
	/BUG:|kernel BUG|WARN|Oops|panic|Call Trace|divide|UBSAN|KASAN|INFO:|possible/' | head -20
[ -n "$DEBUG" ] && dmesg | grep tcp_tide >"$OUT.log"
echo done
sync; echo o >/proc/sysrq-trigger; sleep 5
