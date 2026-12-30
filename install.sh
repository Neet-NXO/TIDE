#!/bin/bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#
# Install, check or remove tcp_tide in one step, see usage():
#
#   curl -fsSL https://raw.githubusercontent.com/Neet-NXO/TIDE/main/install.sh | sudo bash
#
# It fetches the source from GitHub, unless it lies next to this file.
#
# The system default and anything that acts at boot are changed last, after the
# module was built, loaded and has carried traffic. If it crashes the machine
# before that, a reboot is enough to get rid of it.
#
# This runs as root on machines that matter to somebody, so every removal names
# its full path literally: no variable that might be empty.

set -euo pipefail
export LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

repo=https://github.com/Neet-NXO/TIDE
here='' # stays empty if this comes through a pipe
[ ! -f "${BASH_SOURCE[0]:-}" ] || here=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
sources=(Makefile dkms.conf glue.c copies.c memory.c tide.h tide.rs)
pulled=/var/cache/tcp-tide-src
work=/var/cache/tcp-tide
rustdir=/opt/tcp-tide/rust
state=/var/lib/tcp-tide/before
sysctl_conf=/etc/sysctl.d/90-tide.conf
load_conf=/etc/modules-load.d/tcp_tide.conf
param_conf=/etc/modprobe.d/tcp_tide.conf
params=/sys/module/tcp_tide/parameters
log=/var/log/tcp-tide.log
mark='#tcp-tide# '
kernel=$(uname -r)
kdir=/lib/modules/$kernel/build

# The compiler that the module was tested with. The checksums come from
# static.rust-lang.org, so it does not matter which mirror delivers the files.
rust=1.100.1
rust_mirrors="${RUST_MIRROR:-} https://static.rust-lang.org/dist https://rsproxy.cn/dist"
case $(uname -m) in
x86_64)
	host=x86_64-unknown-linux-gnu target=x86_64-unknown-none
	rustc_sum=e8e8f0a79da23a7526aea34f2da59e96ea8f51e4ef5e5a3831f71f41e63a495e
	core_sum=a78f99b5da5611f7992c3cc9d2260b191202ad93aefc25b71fc077225d9a19fc
	;;
aarch64)
	host=aarch64-unknown-linux-gnu target=aarch64-unknown-none-softfloat
	rustc_sum=1c195c642704e29d908f784e4df6b3fd90bc792f8ac8a1b222b1dfa36c8f9e40
	core_sum=fe4af234bffaa6b6169de26dee95bd2a9fd46d4e10379d3032d3413da3286b73
	;;
*)
	host='' target='' rustc_sum='' core_sum=''
	;;
esac

usage() {
	cat <<-EOF
	用法：sudo tcp-tide [install|update|status|uninstall] [选项]

	  install     下载、编译、安装、试传输，然后设为系统默认并开机启用
	  update      升级到最新版本，与 install 相同
	  status      查看是否生效
	  uninstall   卸载，恢复安装前的设置

	选项（只用于 install 和 update，不写就保持原来的值）：
	  --extra=0..4   线路空着等窗口时，没确认的包最多提前多发几份，默认 3；
	                 越大越快，也越费流量，0 为关闭

	环境变量 RUST_MIRROR 可以指定下载 Rust 编译器的镜像，如 https://rsproxy.cn/dist
	EOF
}

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
say() { printf '    %s\n' "$*"; }
warn() { printf '\033[33m    注意：%s\033[0m\n' "$*"; }
die() {
	printf '\n\033[31m失败：%s\033[0m\n' "$1" >&2
	shift
	[ $# -eq 0 ] || printf '%s\n' "$@" >&2
	exit 1
}

# Run with the output in the log; show the end of it if that fails.
run() {
	local from

	echo "+ $*" >>"$log"
	from=$(wc -l <"$log")
	"$@" >>"$log" 2>&1 && return
	tail -n +$((from + 1)) "$log" | tail -n 25 >&2
	return 1
}

# The same for what may fail.
try() {
	echo "+ $*" >>"$log"
	"$@" >>"$log" 2>&1
}

get() { sysctl -n "$1" 2>/dev/null; }
before() { sed -n "s/^$1=//p" "$state"; }

in_container() {
	[ -e /proc/user_beancounters ] && [ ! -d /proc/bc ] && return
	if command -v systemd-detect-virt >/dev/null; then
		systemd-detect-virt --quiet --container
	else
		[ -e /.dockerenv ] || grep -qsa '^container=' /proc/1/environ
	fi
}

have_sources() {
	local f

	[ -n "$here" ] || return
	for f in "${sources[@]}" test/flow.c install.sh; do
		[ -f "$here/$f" ] || return
	done
}

# Get the source and go on with the script that belongs to it.
pull() {
	local url=$repo/archive/refs/heads/main.tar.gz

	step "从 GitHub 下载最新版本"
	say "$repo"
	[ "$here" != "$pulled" ] || die "下载的内容不完整。"
	rm -rf /var/cache/tcp-tide-src
	mkdir -p "$pulled"
	if command -v curl >/dev/null; then
		curl -fsSL --retry 3 --connect-timeout 15 "$url"
	else
		wget -qO- "$url"
	fi | tar -xz -C "$pulled" --strip-components=1 ||
		die "下载不了，请检查这台机器能不能访问 github.com。"
	exec bash "$pulled/install.sh" "$@"
}

check() {
	step "检查系统"
	[ -n "$host" ] || die "只支持 x86-64 和 arm64，这台是 $(uname -m)。"
	! in_container ||
		die "这是容器（LXC、OpenVZ 或 Docker），与宿主机共用内核，不能装内核模块。" \
			"需要 KVM 等完全虚拟化的机器，或者在宿主机上安装。"
	[ "$(printf '%s\n' 5.10 "$kernel" | sort -V | head -n 1)" = 5.10 ] ||
		die "内核 $kernel 太旧，至少要 5.10。"
	[ "$(get kernel.modules_disabled || echo 0)" = 0 ] ||
		die "系统禁止加载内核模块（kernel.modules_disabled=1）。"
	say "内核 $kernel，$(uname -m)"
	[ "$(uname -m)" != aarch64 ] || warn "arm64 只在虚拟机里运行过，没有测过性能，请先在测试机上试。"
}

have_headers() { [ -f "$kdir/include/config/auto.conf" ]; }

no_headers() {
	die "软件源里没有当前内核 $kernel 的头文件，多半是内核已经过时。" \
		"请先更新系统并重启，再运行一次：" "    $1 && sudo reboot" \
		"如果内核是自己装的（不是发行版自带），请安装它配套的头文件包。"
}

in_apt() { [ -n "$(apt-cache show "$1" 2>/dev/null)" ]; }

# Headers of the kernels to come, or the next kernel update would leave the module
# behind: linux-image-amd64 needs linux-headers-amd64, and so on.
future_headers() {
	local p

	# shellcheck disable=SC2016
	dpkg-query -W -f '${db:Status-Status} ${Package}\n' 'linux-image-*' 2>/dev/null |
		sed -n 's/^installed linux-image-\([a-z].*\)/linux-headers-\1/p' |
		while read -r p; do
			! in_apt "$p" || echo "$p"
		done
}

with_apt() {
	local want="gcc libc6-dev make curl ca-certificates xz-utils dkms kmod iproute2"
	local apt="apt-get -y -o DPkg::Lock::Timeout=300" updated=1

	export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
	# Some other repository may be broken, that need not concern us.
	run $apt -o APT::Update::Error-Mode=any update || {
		updated=''
		warn "apt update 有错误，继续尝试"
	}
	if ! have_headers; then
		if ! in_apt "linux-headers-$kernel"; then
			[ -n "$updated" ] || die "软件源没有更新成功，找不到内核头文件。请先让 apt update 不报错。"
			no_headers "sudo apt update && sudo apt full-upgrade"
		fi
		want+=" linux-headers-$kernel"
	fi
	# Newer headers can pull in a newer kernel, which is not for us to decide.
	# shellcheck disable=SC2046,SC2086
	run $apt install --no-install-recommends --no-upgrade $want $(future_headers) ||
		die "安装软件包出错，见上面的输出。"
}

with_dnf() {
	local dnf=$1

	# Without the -matched package of this version dkms would bring the one of the
	# newest kernel, and that kernel with it.
	try "$dnf" -y install "kernel-devel-$kernel" "kernel-devel-matched-$kernel" ||
		have_headers || try "$dnf" -y install "kernel-devel-$kernel" ||
		no_headers "sudo dnf -y upgrade"
	run "$dnf" -y install gcc make curl xz tar kmod iproute iproute-tc elfutils-libelf-devel ||
		die "安装软件包出错，见上面的输出。"
	# dkms is not part of RHEL and its relatives
	try "$dnf" -y install dkms ||
		{ run "$dnf" -y install epel-release && run "$dnf" -y install dkms; } ||
		die "装不上 dkms，请先启用 EPEL 软件源。"
}

module_dirs() { find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n'; }

packages() {
	local tool missing='' kernels new

	step "安装编译工具和内核头文件"
	kernels=$(module_dirs)
	for tool in gcc make curl xz tar dkms modprobe ip tc unshare; do
		command -v $tool >/dev/null || missing+=" $tool"
	done
	have_headers || missing+=" 内核头文件"
	if [ -z "$missing" ]; then
		say "都已经有了"
	elif command -v apt-get >/dev/null; then
		with_apt
	elif command -v dnf >/dev/null; then
		with_dnf dnf
	else
		die "不认识这个发行版的包管理器，请先手动安装：$missing"
	fi
	have_headers || die "内核头文件仍然不完整：$kdir"
	# On Debian the headers of a kernel need the kernel itself.
	new=$(module_dirs | grep -vxF "$kernels" | tr '\n' ' ' || true)
	[ -z "$new" ] || warn "头文件的更新带来了新内核 ${new% }，下次重启会用它，模块也会装进去。"
	! grep -q '^CONFIG_CC_IS_CLANG=y' "$kdir/include/config/auto.conf" ||
		die "这个内核是用 clang 编译的（见于一些第三方内核），本脚本没有支持。" \
			"请换用发行版自带的内核。"
}

fetch() {
	local file=$1 sum=$2 mirror

	for mirror in $rust_mirrors; do
		say "下载 $mirror/$file"
		if try curl -fsSL --retry 2 --connect-timeout 10 --speed-limit 20000 --speed-time 30 \
			-o "$work/$file" "$mirror/$file" &&
			sha256sum --check --quiet <<<"$sum  $work/$file" >>"$log" 2>&1; then
			return
		fi
		say "没有成功"
	done
	die "下载不了 Rust 编译器，或者文件校验不对。"
}

unpack() {
	run tar -xJf "$work/$1.tar.xz" -C "$rustdir" --no-same-owner --strip-components=2 \
		--wildcards "${@:2}" || die "解压出错，见上面的输出。"
}

get_rust() {
	local compiler=rustc-$rust-$host core=rust-std-$rust-$target

	step "准备 Rust 编译器 $rust（放在 /opt/tcp-tide，不影响系统里已有的）"
	if [ "$("$rustdir/bin/rustc" --version 2>/dev/null | cut -d' ' -f2)" = $rust ] &&
		[ -d "$rustdir/lib/rustlib/$target/lib" ]; then
		say "已经有了"
		return
	fi
	mkdir -p /opt
	[ "$(df --output=avail -m /opt | tail -n 1)" -ge 1000 ] ||
		die "/opt 所在的分区至少要有 1 GB 空闲空间。"
	fetch "$compiler.tar.xz" $rustc_sum
	fetch "$core.tar.xz" $core_sum
	rm -rf /opt/tcp-tide/rust
	mkdir -p "$rustdir"
	unpack "$compiler" '*/bin/rustc' '*/lib/*'
	unpack "$core" '*/lib/*'
	run "$rustdir/bin/rustc" --version || die "Rust 编译器运行不了。"
}

# In a copy, so that nothing has changed yet if it does not compile.
try_build() {
	step "试编译"
	mkdir "$work/build"
	(cd "$here" && cp "${sources[@]}" "$work/build/")
	run make -C "$work/build" KDIR="$kdir" ||
		die "编译不过，见上面的输出。完整记录在 $log。"
	say "通过"
}

remove_module_files() {
	local v

	for v in $(find /var/lib/dkms/tcp-tide -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' \
		-printf '%f\n' 2>/dev/null || true); do
		try dkms remove -m tcp-tide -v "$v" --all || true
	done
	rm -rf /var/lib/dkms/tcp-tide /usr/src/tcp-tide-[0-9]*
	# what "make install" leaves
	find /lib/modules -name 'tcp_tide.ko*' -delete
	depmod -a
}

install_module() {
	local version other

	version=$(sed -n 's/^PACKAGE_VERSION="\(.*\)"/\1/p' "$here/dkms.conf")
	step "安装模块 $version（用 DKMS，以后更新内核会自动重编）"
	cp "$here/install.sh" /usr/local/sbin/tcp-tide
	chmod 755 /usr/local/sbin/tcp-tide
	remove_module_files
	mkdir "/usr/src/tcp-tide-$version"
	(cd "$here" && cp "${sources[@]}" "/usr/src/tcp-tide-$version/")
	run dkms add -m tcp-tide -v "$version" &&
		run dkms install -m tcp-tide -v "$version" -k "$kernel" ||
		die "DKMS 安装出错，见上面的输出。完整记录在 $log。"
	say "已装入 $kernel"
	# A newer kernel may be waiting for the next boot.
	for other in /lib/modules/*/modules.builtin; do
		other=$(basename "$(dirname "$other")")
		if [ "$(printf '%s\n' "$other" "$kernel" | sort -V | tail -n 1)" = "$kernel" ]; then
			continue
		elif try dkms install -m tcp-tide -v "$version" -k "$other"; then
			say "已装入 $other"
		else
			warn "没有装进较新的内核 $other，用它启动时会退回系统原来的算法"
		fi
	done
}

# Fails if the module from before cannot be replaced now.
load_module() {
	local out

	step "加载模块"
	if [ -d /sys/module/tcp_tide ]; then
		[ "$(get net.ipv4.tcp_congestion_control)" != tide ] ||
			sysctl -qw net.ipv4.tcp_congestion_control="$(before cc)"
		if ! try rmmod tcp_tide; then
			warn "还有连接在用以前装的模块（通常就是这个 SSH 连接），它们不受影响。"
			warn "新版本已经装好，重启后生效。"
			return 1
		fi
	fi
	if ! out=$(modprobe tcp_tide 2>&1); then
		echo "$out" >>"$log"
		case $out in
		*"Key was rejected"* | *"not permitted"*)
			die "内核拒绝没有登记签名的模块，这台机器多半开着 Secure Boot。" "$out" \
				"可以在主板或虚拟机的设置里关闭 Secure Boot，或者按 dkms 的说明登记它的签名密钥，" \
				"然后重新运行。系统的默认设置没有改动，不想继续就运行 sudo tcp-tide uninstall 清除。"
			;;
		esac
		die "加载不了模块。" "$out" "$(dmesg 2>/dev/null | grep tcp_tide | tail -n 5)"
	fi
	say "已加载"
}

# Real traffic in a network namespace of its own, with delay and loss if the kernel
# has netem. Nothing outside can see it.
try_traffic() {
	local out taint

	step "试传输"
	run gcc -O2 -o "$work/flow" "$here/test/flow.c" || die "编译不了测试程序。"
	taint=$(get kernel.tainted)
	try modprobe sch_netem || true
	# shellcheck disable=SC2016
	out=$(timeout 60 unshare --net --pid --fork --kill-child sh -c '
		ip link set lo up
		tc qdisc add dev lo root netem delay 10ms loss 2% limit 20000 2>/dev/null || echo plain
		"$0" recv 5001 &
		sleep 1
		"$0" send 127.0.0.1 5001 tide 0 5 1
		"$0" send 127.0.0.1 5001 tide 0 3 0 50000' "$work/flow" 2>&1) || true
	echo "$out" >>"$log"
	# 128: the kernel hit a bug, 512: it warned
	[ $(($(get kernel.tainted) & ~taint & (128 | 512))) = 0 ] ||
		die "试传输时内核报错，没有设为默认。请重启机器，然后运行 sudo tcp-tide uninstall。" \
			"$(dmesg | tail -n 30)"
	if ! grep -q '^cc=tide mbps=[1-9]' <<<"$out" || ! grep -q '^cc=tide fetch=.* mean=[1-9]' <<<"$out"; then
		die "试传输没有成功，没有设为默认。运行 sudo tcp-tide uninstall 可以清除。" "$out"
	fi
	if grep -q '^plain' <<<"$out"; then
		say "通过（内核没有 netem，没有模拟丢包）"
	else
		say "通过（模拟往返 20 ms、丢包 2%）"
	fi
}

remember() {
	local cc

	[ ! -f "$state" ] || return 0
	cc=$(get net.ipv4.tcp_congestion_control)
	[ "$cc" != tide ] || cc=cubic
	mkdir -p "${state%/*}"
	{
		echo "cc=$cc"
		echo "qdisc=$(get net.core.default_qdisc)"
		echo "wmem=$(get net.ipv4.tcp_wmem | tr '\t' ' ')"
	} >"$state"
}

# The largest send buffer of a connection. The usual 4 MB are enough for 1 Gbps at
# 15 ms, but not at 200 ms, and with loss it takes several times as much. The
# kernel only uses what a connection needs, and it limits all of them together.
send_buffer() {
	local min def max want

	read -r min def max <<<"$(before wmem)"
	want=$(($(sed -n 's/^MemTotal: *\([0-9]*\) kB/\1/p' /proc/meminfo) / 16 * 1024))
	[ $want -le $((256 << 20)) ] || want=$((256 << 20))
	[ $want -le "$max" ] || echo "$min $def $want"
}

# Files that say something about $1, a regular expression, and are read after ours.
# Debian has a link to /etc/sysctl.conf among them.
settings_with() {
	local f

	for f in /etc/sysctl.conf /etc/sysctl.d/*.conf; do
		if [[ $f = /etc/sysctl.conf || $f > $sysctl_conf ]] && grep -qsE "$1" "$f"; then
			readlink -f "$f"
		fi
	done | sort -u
}

# The last one wins, and scripts that switch BBR on like to leave theirs there.
silence_others() {
	local f keys="^[[:space:]]*-?($1)[[:space:]]*="

	for f in $(settings_with "$keys"); do
		sed -i -E "s@$keys@$mark&@" "$f"
		say "$f 里有相同的设置，已注释掉，卸载时恢复"
	done
}

set_params() {
	local e=$extra

	[ -n "$e" ] || e=$(sed -n 's/.*extra=\([0-4]\).*/\1/p' "$param_conf" 2>/dev/null || true)
	echo "options tcp_tide extra=${e:-3}" >"$param_conf"
	[ ! -w $params/extra ] || echo "${e:-3}" >$params/extra
}

persist() {
	local wmem qdisc='net.core.default_qdisc = fq'

	step "设为系统默认，并开机启用"
	wmem=$(send_buffer)
	silence_others "net[./]core[./]default_qdisc|net[./]ipv4[./]tcp_(congestion_control${wmem:+|wmem})"
	try modprobe sch_fq || true
	try sysctl -w net.core.default_qdisc=fq || qdisc='# 内核没有 fq'
	{
		echo "# 由 tcp-tide 生成，用 sudo tcp-tide uninstall 卸载"
		echo "$qdisc"
		echo "net.ipv4.tcp_congestion_control = tide"
		[ -z "$wmem" ] || echo "net.ipv4.tcp_wmem = $wmem"
	} >"$sysctl_conf"
	echo tcp_tide >"$load_conf"
	set_params
	try sysctl -p "$sysctl_conf" || true
	[ "$(get net.ipv4.tcp_congestion_control)" = tide ] || die "没能设为默认，见 $log。"
	say "完成"
}

install() {
	check
	echo "== $(date) install, $kernel" >>"$log"
	rm -rf /var/cache/tcp-tide
	mkdir -p "$work"
	trap 'rm -rf /var/cache/tcp-tide /var/cache/tcp-tide-src' EXIT
	packages
	get_rust
	try_build
	remember
	install_module
	if load_module; then
		try_traffic
	fi
	persist
	step "部署完成，新建立的连接都会使用 TIDE"
	status
	printf '\n'
	say "查看  tcp-tide status"
	say "升级  sudo tcp-tide update"
	say "卸载  sudo tcp-tide uninstall"
}

status() {
	if [ ! -d /sys/module/tcp_tide ]; then
		say "模块            没有加载"
	else
		say "模块            $(cat /sys/module/tcp_tide/version)$(sed 's/^/，extra=/' $params/extra 2>/dev/null || echo '，旧版本，重启后换成新的')"
	fi
	say "系统默认算法    $(get net.ipv4.tcp_congestion_control)"
	say "队列算法        $(get net.core.default_qdisc)"
	say "发送缓冲上限    $(($(get net.ipv4.tcp_wmem | cut -f3) >> 20)) MB"
	say "正在使用的连接  $(ss -Htin state established 2>/dev/null | grep -cw tide || true) 条"
	if [ -f "$sysctl_conf" ] && [ -f "$load_conf" ]; then
		say "开机启用        是"
	else
		say "开机启用        否"
	fi
	say "已装入的内核    $(find /lib/modules -name 'tcp_tide.ko*' | sed 's@/lib/modules/\([^/]*\)/.*@\1@' | sort -V | tr '\n' ' ')"
}

uninstall() {
	local f

	step "卸载"
	echo "== $(date) uninstall, $kernel" >>"$log"
	rm -f /etc/sysctl.d/90-tide.conf /etc/modules-load.d/tcp_tide.conf /etc/modprobe.d/tcp_tide.conf
	for f in $(settings_with "^$mark"); do
		sed -i "s/^$mark//" "$f"
		say "已恢复 $f"
	done
	if [ -f "$state" ]; then
		try sysctl -w net.ipv4.tcp_congestion_control="$(before cc)" ||
			try sysctl -w net.ipv4.tcp_congestion_control=cubic || true
		try sysctl -w net.core.default_qdisc="$(before qdisc)" || true
		try sysctl -w net.ipv4.tcp_wmem="$(before wmem)" || true
	elif [ "$(get net.ipv4.tcp_congestion_control)" = tide ]; then
		try sysctl -w net.ipv4.tcp_congestion_control=cubic || true
	fi
	remove_module_files
	rm -rf /opt/tcp-tide /var/lib/tcp-tide
	rm -f /usr/local/sbin/tcp-tide
	if [ -d /sys/module/tcp_tide ] && ! try rmmod tcp_tide; then
		warn "还有连接在用模块（通常就是这个 SSH 连接），它们结束或重启后它才会离开内存。"
	fi
	say "完成。默认算法是 $(get net.ipv4.tcp_congestion_control)。gcc、dkms 等软件包没有删除。"
}

main() {
	local arg command=install

	for arg; do
		case $arg in
		install | update) command=install ;;
		status | uninstall) command=$arg ;;
		--extra=[0-4]) extra=${arg#*=} ;;
		--greedy=* | --copies=*) warn "0.4 版起没有这个选项了，忽略 $arg" ;;
		-h | --help) usage && return ;;
		*) usage >&2 && return 2 ;;
		esac
	done
	if [ $command = status ]; then
		status
		return
	fi
	[ "$(id -u)" = 0 ] || die "需要 root 权限，请在命令前加上 sudo。"
	# Someone whose SSH connection broke may try again while the first one goes on.
	exec 9>/run/tcp-tide.lock
	flock -n 9 || die "上一次运行还没有结束，请稍等，进展见 $log。"
	if [ $command = install ] && ! have_sources; then
		pull "$@"
	fi
	$command
}

# Nothing has run up to here, so a download that breaks off does no harm. And what
# it starts must not read the rest of the script from the pipe.
extra=''
main "$@" </dev/null
