#!/bin/bash
# Everything that is unusual in the life of a connection, see stress.py, and the
# module coming and going. Best with a UML kernel that has KASAN and PROVE_LOCKING.
#   UML=path/to/linux KO=path/to/tcp_tide.ko ./stress.sh
if [ $$ != 1 ]; then
	here=$(cd "$(dirname "$0")" && pwd)
	: "${UML:?path of a UML kernel}" "${KO:?path of tcp_tide.ko}"
	out=$(mktemp /tmp/tide-XXXXXX)
	timeout ${LIMIT:-600} "$UML" mem=3G root=/dev/root rootfstype=hostfs rootflags=/ rw \
		init="$here/stress.sh" time-travel=inf-cpu con=null con0=null,fd:1 quiet loglevel=1 \
		OUT=$out KO="$KO" HERE="$here" >$out.con 2>&1 </dev/null
	grep -v '^done' $out
	grep -q '^done' $out || { echo "FAILED"; tail -5 $out.con; }
	rm -f $out $out.con
	exit
fi

exec >"$OUT" 2>&1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc; mount -t sysfs sys /sys
ip link set lo up mtu 1500
tc qdisc add dev lo root netem delay 8ms 1ms loss 4% limit 10000
for n in 1 2 3 4 5; do
	insmod "$KO" extra=$((n % 5)) || echo "insmod failed"
	python3 -I "$HERE/stress.py" 6 $n
	# connections may still be closing, and their timers running
	for i in $(seq 400); do
		rmmod tcp_tide 2>/dev/null && break
		ss -K state all >/dev/null 2>&1; sleep 0.05
	done
	grep -q tcp_tide /proc/modules && echo "rmmod failed"
done
# UML itself has unaligned accesses, enough of them to hide a fault of ours.
dmesg | grep -v 'ommand line' | awk '
	/misaligned-access/ && !/tcp_tide/ { skip = 1; next }
	/Call Trace/ && skip { skip = 0; next }
	/BUG:|kernel BUG|WARN|Oops|panic|Call Trace|divide|UBSAN|KASAN|INFO:|possible/' | head -20
echo done
sync; echo o >/proc/sysrq-trigger; sleep 5
