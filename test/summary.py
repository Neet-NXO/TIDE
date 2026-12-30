#!/usr/bin/env python3
"""Average the output of matrix.sh over repeated runs, one line per scenario
and algorithm: mean, standard error and (min-max) over the runs."""
import re
import sys

num = lambda key, l: float(re.search(key + r'=([\d.]+)', l)[1])
runs, order, name, capacity = {}, [], None, {}
for l in sys.stdin:
    if l.startswith('=='):
        name = l.strip()[3:]
        runs.setdefault(name, []).append([])
        key = re.sub('tide|bbr|cubic', '', name)
        if key not in order:
            order.append(key)
    elif l.startswith('cc='):
        runs[name][-1].append(l)
    elif l.startswith('capacity:'):
        capacity[id(runs[name][-1])] = float(l.split()[1])
    elif re.search('FAIL|BUG|WARN|rmmod', l):
        print('!!', name, l.strip())

mean = lambda v: sum(v) / len(v)
stderr = lambda v: (sum((x - mean(v)) ** 2 for x in v) / max(len(v) - 1, 1) / len(v)) ** .5
for name in sorted(runs, key=lambda n: (order.index(re.sub('tide|bbr|cubic', '', n)), n)):
    r = [x for x in runs[name] if x]
    if not r:
        continue
    flows, rest = name.split(' ', 1)
    head = '%-5s n=%-2d %-90s' % (flows.split('@')[0], len(r[0]), rest[:90])
    if 'fetch=' in r[0][0]:
        done = [x[0] for x in r if num(' n', x[0])]
        print(head, 'n=%3d' % sum(num(' n', x) for x in done), end=' ')
        print('median=%6.0fms p90=%6.0fms max=%6.0fms runs=%d' % (
            mean([num('median', x) for x in done]), mean([num('p90', x) for x in done]),
            max(num('max', x) for x in done), len(r)) if done else 'none completed')
        continue
    total = [sum(num('mbps', l) for l in x) for x in r]
    retr = [sum(num('mbps', l) * num('retrans', l) for l in x) / max(t, .01) for x, t in zip(r, total)]
    jain = [sum(num('mbps', l) for l in x) ** 2 / len(x) /
            max(sum(num('mbps', l) ** 2 for l in x), 1e-9) for x in r]
    if id(r[0]) in capacity:
        # the path is different in every run
        used = [100 * t / capacity[id(x)] for x, t in zip(r, total)]
        print(head, 'used=%3.0f%% of what the path could carry (%.0f-%.0f)' % (
            mean(used), min(used), max(used)), end=' ')
        head = ''
    print(head, 'mbps=%6.1f +-%5.1f (%.1f-%.1f) retrans=%5.2f%% rtt=%6.1f rwnd=%2.0f%% jain=%.2f runs=%d' % (
        mean(total), stderr(total), min(total), max(total), mean(retr),
        mean([mean([num('rtt', l) for l in x]) for x in r]),
        mean([mean([num('rwnd_lim', l) for l in x]) for x in r]), mean(jain), len(r)))
