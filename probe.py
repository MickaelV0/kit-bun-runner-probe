"""One cold, locked install; publish only fixed events and process metadata."""

import collections
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

KIT_SHA = '4d61ccc6007044c3725adb440255c888605a7a02'
LOCK_HASH = 'fc5b65ac5a78e439dbcff983c61ca7cc477b4f021a174865d70334f83dcf718d'
BUN_REV = '1.4.5+a7733435c'
NODE_VERSION = 'v26.13.1'
SAMPLES = (0.25, 1, 3, 10, 25, 50, 90, 150, 210, 260)
COUNTERS = ('rchar', 'wchar', 'read_bytes', 'write_bytes')
NAMES = {'bun', 'bash', 'sh', 'git', 'lefthook', 'node'}
TCP_STATES = {'ESTAB', 'SYN-SENT', 'SYN-RECV', 'FIN-WAIT-1', 'FIN-WAIT-2',
              'TIME-WAIT', 'CLOSE-WAIT', 'LAST-ACK', 'CLOSING', 'CLOSED'}


def emit(event, **fields):
    sys.stdout.write(json.dumps({'event': event, **fields}, separators=(',', ':')) + '\n')
    sys.stdout.flush()


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ''


def process_tree(root):
    pending = collections.deque([root])
    processes = {}
    while pending and len(processes) < 32:
        pid = pending.popleft()
        if pid in processes:
            continue
        base = Path('/proc') / str(pid)
        name = read(base / 'comm')
        if not name:
            continue
        try:
            threads = sorted((base / 'task').iterdir())[:128]
        except OSError:
            continue
        waits = collections.Counter()
        for task in threads:
            stat = read(task / 'stat').rsplit(') ', 1)
            if len(stat) == 2 and stat[1] and stat[1][0] in 'RSDTtXZPIWK':
                wchan = read(task / 'wchan')
                key = wchan if re.fullmatch(r'[A-Za-z0-9_]{1,80}', wchan) else '?'
                waits[f'{stat[1][0]}:{key}'] += 1
            pending.extend(int(x) for x in read(task / 'children').split() if x.isdecimal())
        io = {key: int(value) for key, value in
              re.findall(r'^(\w+): (\d+)$', read(base / 'io'), re.M) if key in COUNTERS}
        stat = read(base / 'stat').rsplit(') ', 1)
        fields = stat[1].split() if len(stat) == 2 else []
        cpu = sum(map(int, fields[11:13])) if len(fields) >= 13 else None
        processes[pid] = {'pid': pid, 'comm': name if name in NAMES else 'other',
                          'wait': dict(waits), 'io': io, 'cpu_ticks': cpu}
    return processes


def socket_summary(pids, env):
    try:
        raw = subprocess.check_output(['/usr/bin/ss', '-Htinpoe'], env=env,
                                      stderr=subprocess.DEVNULL, text=True, timeout=1)
    except (OSError, subprocess.SubprocessError):
        return None
    sockets = []
    for row in re.split(r'\n(?=\S)', raw.strip()):
        first = row.splitlines()[0].split() if row else []
        if len(first) < 5 or first[0] not in TCP_STATES or not all(x.isdecimal() for x in first[1:3]):
            continue
        owners = sorted(pids.intersection(int(pid) for pid in re.findall(r'\bpid=(\d+),', row)))
        if not owners:
            continue
        inode = re.search(r'\bino:(\d+)', row)
        meta = dict(re.findall(r'\b(bytes_acked|bytes_received|bytes_sent|retrans):([\d/]+)', row))
        sockets.append({'owners': owners, 'id': int(inode[1]) if inode else None, 'state': first[0],
                        'recvq': int(first[1]), 'sendq': int(first[2]), **meta})
    sockets.sort(key=lambda sock: sock['id'] or 0)
    return {'total': len(sockets), 'sockets': sockets[:32]}


def sample(pid, started, env):
    processes = process_tree(pid)
    pids = set(processes)
    locks = read(Path('/proc/locks'))
    waiters = sorted(pids.intersection(int(pid) for pid in
                     re.findall(r'^\d+:\s+->\s+\S+\s+\S+\s+\S+\s+(\d+)\s', locks, re.M)))
    emit('sample', seconds=round(time.monotonic() - started, 3), processes=list(processes.values()),
         lock_waiters=waiters, tcp=socket_summary(pids, env))


def read_markers(stream, started):
    for line in iter(lambda: stream.readline(4096), b''):
        line = line.strip()
        if line == b'Resolving dependencies':
            marker = 'resolving'
        elif re.fullmatch(rb'Resolved, downloaded and extracted \[\d+\]', line):
            marker = 'resolution-marker'
        elif line == b'$ bun --no-env-file --config=config/kit/bunfig.gates.toml --no-install scripts/kit/invalidate-vitest-cache.ts':
            marker = 'postinstall-announced'
        elif line.startswith(b'$ git config --get core.hooksPath '):
            marker = 'prepare-announced'
        elif re.match(rb'^\d+ packages? installed \[', line):
            marker = 'install-summary'
        else:
            continue
        emit(marker, seconds=round(time.monotonic() - started, 3))


def output(args, env):
    return subprocess.check_output(args, env=env, stderr=subprocess.PIPE, text=True, timeout=5).strip()


def lock_hash():
    with open('bun.lock', 'rb') as lock:
        return hashlib.file_digest(lock, 'sha256').hexdigest()


def install(bun, env):
    started = time.monotonic()
    emit('install-start')
    with subprocess.Popen([bun, 'install', '--frozen-lockfile', '--minimum-release-age', '0'],
                          env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, start_new_session=True) as proc:
        def forward(signum, _frame):
            try:
                os.killpg(proc.pid, signum)
            except ProcessLookupError:
                pass

        signals = (signal.SIGINT, signal.SIGTERM)
        previous = [signal.signal(sig, forward) for sig in signals]
        reader = threading.Thread(target=read_markers, args=(proc.stdout, started), daemon=True)
        try:
            reader.start()
            for offset in SAMPLES:
                try:
                    proc.wait(timeout=max(0, started + offset - time.monotonic()))
                    break
                except subprocess.TimeoutExpired:
                    sample(proc.pid, started, env)
            code = proc.wait()
            reader.join(timeout=1)
        finally:
            if proc.poll() is None:
                forward(signal.SIGKILL, None)
            for sig, old in zip(signals, previous):
                signal.signal(sig, old)
    same_lock = lock_hash() == LOCK_HASH
    emit('install-exit', seconds=round(time.monotonic() - started, 3), code=code, lock_unchanged=same_lock)
    return (code if code >= 0 else 128 - code) if code else int(not same_lock)


def main():
    bun, node = shutil.which('bun'), shutil.which('node')
    if not bun or not node:
        emit('refused', reason='missing-runtime')
        return 1
    with tempfile.TemporaryDirectory(prefix='install-probe-') as home:
        env = {'PATH': f'{Path(bun).parent}:{Path(node).parent}:/usr/bin:/bin',
               'HOME': home, 'BUN_INSTALL_CACHE_DIR': f'{home}/cache', 'CI': 'true',
               'GITHUB_ACTIONS': 'true', 'NO_COLOR': '1'}
        if tracking_id := os.environ.get('RUNNER_TRACKING_ID'):
            # Keep the runner's orphan cleanup marker, not its credentials.
            env['RUNNER_TRACKING_ID'] = tracking_id
        if output(['/usr/bin/git', 'rev-parse', 'HEAD'], env) != KIT_SHA or lock_hash() != LOCK_HASH:
            emit('refused', reason='wrong-source-or-lock')
            return 1
        if output([bun, '--revision'], env) != BUN_REV or output([node, '--version'], env) != NODE_VERSION:
            emit('refused', reason='wrong-runtime')
            return 1
        if Path('node_modules').exists():
            emit('refused', reason='populated-worktree')
            return 1
        emit('inputs', kit=KIT_SHA, lock_sha256=LOCK_HASH, bun=BUN_REV, node=NODE_VERSION, cache='empty')
        return install(bun, env)


if __name__ == '__main__':
    try:
        status = main()
    except Exception as error:
        emit('probe-error', kind=type(error).__name__)
        status = 1
    raise SystemExit(status)
