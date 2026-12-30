// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Minimal bulk TCP sender/receiver for the test bed.
 *
 *   flow recv PORT                     count bytes until EOF
 *   flow send HOST PORT CC START SECS SKIP [BYTES]
 *
 * The sender prints one line: goodput after SKIP seconds, mean smoothed RTT,
 * retransmitted share, share of busy time spent blocked on the peer's receive
 * window and on our send buffer, and the goodput of every second. With BYTES it
 * instead sends that much over one new connection after the other for SECS
 * seconds and prints how long they took, from connect() to the last ACK.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void die(const char *what)
{
	fprintf(stderr, "flow: %s: %s\n", what, strerror(errno));
	exit(1);
}

static char buf[1 << 18];

static void do_recv(int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int one = 1, s = socket(AF_INET, SOCK_STREAM, 0), c;

	signal(SIGCHLD, SIG_IGN);
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(s, (void *)&a, sizeof(a)) || listen(s, 16))
		die("listen");
	for (;;) {
		c = accept(s, NULL, NULL);
		if (c < 0)
			die("accept");
		if (!fork()) {
			while (read(c, buf, sizeof(buf)) > 0)
				;
			exit(0);
		}
		close(c);
	}
}

static int cmp(const void *a, const void *b)
{
	return *(double *)a > *(double *)b ? 1 : -1;
}

/* One transfer; returns its duration, or -1 when out of time. */
static double fetch(struct sockaddr_in *a, const char *cc, long bytes, double end)
{
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct timeval tv = { .tv_usec = 20000 };
	struct linger rst = { .l_onoff = 1 };
	double t0 = now(), t;
	struct tcp_info ti;
	socklen_t len;
	long left = bytes, n;

	if (setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, cc, strlen(cc)))
		die(cc);
	setsockopt(s, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	connect(s, (void *)a, sizeof(*a));
	for (;;) {
		t = now();
		if (t > end)
			break;
		if (left) {
			n = write(s, buf, left < (long)sizeof(buf) ? left :
				  (long)sizeof(buf));
			if (n > 0)
				left -= n;
			else
				usleep(500);
			continue;
		}
		len = sizeof(ti);
		getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &len);
		if (ti.tcpi_bytes_acked >= (unsigned long long)bytes) {
			close(s);
			return t - t0;
		}
		usleep(500);
	}
	close(s);
	return -1;
}

int main(int argc, char **argv)
{
	struct sockaddr_in a = { .sin_family = AF_INET };
	double start, secs, skip, t0, t, next, rtt_sum = 0;
	unsigned long long acked0 = 0, last = 0, sent0 = 0, retr0 = 0;
	char per_sec[4096] = "", *p = per_sec;
	int s, n = 0, marked = 0, low = 1 << 17;
	struct timeval tv = { .tv_usec = 20000 };
	struct tcp_info ti;
	struct linger rst = { .l_onoff = 1 };
	socklen_t len;

	if (argc == 3 && !strcmp(argv[1], "recv"))
		do_recv(atoi(argv[2]));
	if ((argc != 8 && argc != 9) || strcmp(argv[1], "send"))
		return 2;
	signal(SIGPIPE, SIG_IGN);
	a.sin_port = htons(atoi(argv[3]));
	inet_pton(AF_INET, argv[2], &a.sin_addr);
	start = atof(argv[5]);
	secs = atof(argv[6]);
	skip = atof(argv[7]);
	usleep(start * 1e6);

	if (argc == 9) {
		static double d[4096];
		double sum = 0;

		for (t0 = now(); n < 4096; sum += d[n++]) {
			d[n] = fetch(&a, argv[4], atol(argv[8]), t0 + secs);
			if (d[n] < 0)
				break;
		}
		qsort(d, n, sizeof(*d), cmp);
		printf("cc=%s fetch=%s n=%d mean=%.0fms median=%.0fms p90=%.0fms max=%.0fms\n",
		       argv[4], argv[8], n, n ? sum / n * 1e3 : -1,
		       n ? d[n / 2] * 1e3 : -1, n ? d[n * 9 / 10] * 1e3 : -1,
		       n ? d[n - 1] * 1e3 : -1);
		return 0;
	}

	s = socket(AF_INET, SOCK_STREAM, 0);
	if (setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, argv[4], strlen(argv[4])))
		die(argv[4]);
	setsockopt(s, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &low, sizeof(low));
	setsockopt(s, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(s, (void *)&a, sizeof(a)) && errno != EINPROGRESS)
		die("connect");
	do {	/* SO_SNDTIMEO also cuts connect() short */
		usleep(1000);
		len = sizeof(ti);
		getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &len);
	} while (ti.tcpi_state == 2 /* SYN_SENT */);

	t0 = now();
	next = t0 + 1;
	for (;;) {
		if (write(s, buf, sizeof(buf)) < 0 && errno != EAGAIN)
			die("write");
		t = now();
		if (t < next && (marked || t < t0 + skip))
			continue;
		len = sizeof(ti);
		getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &len);
		if (!marked && t >= t0 + skip) {
			marked = 1;
			acked0 = ti.tcpi_bytes_acked;
			sent0 = ti.tcpi_segs_out;
			retr0 = ti.tcpi_total_retrans;
			skip = t - t0;
		}
		if (t >= next) {
			p += snprintf(p, per_sec + sizeof(per_sec) - p, " %.0f",
				      (ti.tcpi_bytes_acked - last) * 8 / 1e6);
			last = ti.tcpi_bytes_acked;
			next += 1;
			if (marked) {
				rtt_sum += ti.tcpi_rtt / 1e3;
				n++;
			}
		}
		if (t >= t0 + secs)
			break;
	}
	printf("cc=%s mbps=%.1f rtt=%.1f retrans=%.2f%% rwnd_lim=%.0f%% sndbuf_lim=%.0f%% sec=[%s ]\n", argv[4],
	       (ti.tcpi_bytes_acked - acked0) * 8 / 1e6 / (t - t0 - skip),
	       n ? rtt_sum / n : 0.0,
	       100.0 * (ti.tcpi_total_retrans - retr0) /
	       (ti.tcpi_segs_out - sent0 ? ti.tcpi_segs_out - sent0 : 1),
	       100.0 * ti.tcpi_rwnd_limited / (ti.tcpi_busy_time ? ti.tcpi_busy_time : 1),
	       100.0 * ti.tcpi_sndbuf_limited / (ti.tcpi_busy_time ? ti.tcpi_busy_time : 1),
	       per_sec);
	return 0;
}
