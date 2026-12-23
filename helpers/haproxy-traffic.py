#!/usr/bin/env python3
"""Takes one Identity node out of its HAProxy balancers and puts it back.

usage: haproxy-traffic.py drain|restore|status <node>

IDENTITY_BALANCER_SERVERS maps each node to every balancer entry that sends it
traffic, as comma-separated node=balancer-host/backend/server items. A node may
appear several times, once per balancer.

drain    refuses to act unless every balancer has another server available,
         then stops new requests and waits for the current ones.
restore  puts back only servers that are draining and waits until every
         balancer considers them healthy.
status   only reads.

A server under maintenance is never touched: someone took it out on purpose.
State changes go through the HAProxy admin socket, so they are not written to
the configuration and a HAProxy reload discards them.

Optional: IDENTITY_BALANCER_SOCKET (/run/haproxy/admin.sock),
IDENTITY_DRAIN_SECONDS (10), IDENTITY_RESTORE_SECONDS (40) and the
IDENTITY_SSH_* variables of verify-production-cluster.sh.
"""
import os
import re
import shlex
import subprocess
import sys
import time

RUNNING = 2
MAINTENANCE = 0x01 | 0x02 | 0x04 | 0x20 | 0x40
FORCED_DRAIN = 0x08

SOCKET_CLIENT = """
import socket, sys
for command in sys.argv[2:]:
    client = socket.socket(socket.AF_UNIX)
    client.settimeout(5)
    client.connect(sys.argv[1])
    client.sendall((command + "\\n").encode())
    while True:
        data = client.recv(65536)
        if not data:
            break
        sys.stdout.write(data.decode())
    client.close()
"""


class TrafficError(Exception):
    pass


def log(message):
    print(f"[traffic] {message}", flush=True)


def seconds(name, default):
    return float(os.environ.get(name, default))


def entries(node):
    found = []
    for item in filter(None, map(str.strip, os.environ.get("IDENTITY_BALANCER_SERVERS", "").split(","))):
        match = re.fullmatch(r"([\w.-]+)=([\w.-]+)/([\w.-]+)/([\w.-]+)", item)
        if match is None:
            raise TrafficError(f"invalid IDENTITY_BALANCER_SERVERS item: {item}")
        if match[1] == node:
            found.append(match.groups()[1:])
    if not found:
        raise TrafficError(f"{node} has no entry in IDENTITY_BALANCER_SERVERS")
    return found


def haproxy(balancer, *commands):
    environment = os.environ
    ssh = ["ssh", "-o", "BatchMode=yes",
           "-o", f"ConnectTimeout={environment.get('IDENTITY_SSH_CONNECT_TIMEOUT', '10')}",
           "-o", f"StrictHostKeyChecking={environment.get('IDENTITY_SSH_STRICT_HOST_KEY_CHECKING', 'yes')}",
           "-p", environment.get("IDENTITY_SSH_PORT", "26492")]
    if environment.get("IDENTITY_SSH_KEY"):
        ssh += ["-i", environment["IDENTITY_SSH_KEY"]]
    path = environment.get("IDENTITY_BALANCER_SOCKET", "/run/haproxy/admin.sock")
    remote = shlex.join(["python3", "-c", SOCKET_CLIENT, path, *commands])
    try:
        result = subprocess.run(
            [*ssh, f"{environment.get('IDENTITY_SSH_USER', 'root')}@{balancer}", remote],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise TrafficError(f"{balancer}: no answer") from None
    if result.returncode != 0:
        detail = (result.stderr.strip().splitlines() or ["no output"])[-1]
        raise TrafficError(f"{balancer}: {detail}")
    return result.stdout


def servers(balancer, backend):
    """Server name -> (operational state, administrative state)."""
    output = haproxy(balancer, f"show servers state {backend}")
    lines = [line for line in output.splitlines() if line.strip()]
    header = next((line for line in lines if line.startswith("# ")), None)
    if header is None:
        raise TrafficError(f"{balancer}: cannot read backend {backend}")
    names = header[2:].split()
    rows = (dict(zip(names, line.split())) for line in lines[lines.index(header) + 1:])
    return {row["srv_name"]: (int(row["srv_op_state"]), int(row["srv_admin_state"])) for row in rows}


def state_of(entry):
    balancer, backend, server = entry
    known = servers(balancer, backend)
    if server not in known:
        raise TrafficError(f"{balancer}: {backend}/{server} does not exist")
    return known[server], known


def set_state(entry, state):
    balancer, backend, server = entry
    output = haproxy(balancer, f"set server {backend}/{server} state {state}").strip()
    if output:
        raise TrafficError(f"{balancer}: {output}")


def active_sessions(entry):
    balancer, backend, server = entry
    lines = haproxy(balancer, "show stat").splitlines()
    names = lines[0].lstrip("# ").split(",")
    for line in lines[1:]:
        row = dict(zip(names, line.split(",")))
        if row.get("pxname") == backend and row.get("svname") == server:
            return int(row["scur"] or 0)
    raise TrafficError(f"{balancer}: no statistics for {backend}/{server}")


def drain(node):
    targets = []
    # Every balancer is checked before any of them changes.
    for entry in entries(node):
        (_, admin), known = state_of(entry)
        label = "/".join(entry)
        if admin & MAINTENANCE:
            log(f"{label}: under maintenance, left alone")
            continue
        if admin & FORCED_DRAIN:
            raise TrafficError(f"{label} is already draining; check why and run restore first")
        if not any(name != entry[2] and operational == RUNNING and other == 0
                   for name, (operational, other) in known.items()):
            raise TrafficError(f"{label}: no other server is available, refusing to drain")
        targets.append(entry)

    changed = []
    try:
        for entry in targets:
            # Before the call: a lost answer may still have changed the state.
            changed.append(entry)
            set_state(entry, "drain")
            if not state_of(entry)[0][1] & FORCED_DRAIN:
                raise TrafficError(f"{'/'.join(entry)} did not start draining")
            log(f"{'/'.join(entry)}: draining")
    except TrafficError:
        for entry in changed:
            try:
                set_state(entry, "ready")
            except TrafficError as error:
                log(f"CRITICAL: {'/'.join(entry)} may still be draining: {error}")
        raise

    deadline = time.monotonic() + seconds("IDENTITY_DRAIN_SECONDS", 10)
    while targets:
        targets = [entry for entry in targets if active_sessions(entry) > 0]
        if targets and time.monotonic() >= deadline:
            # Long-lived connections (Blazor circuits) end with the restart.
            log("open connections remain; continuing")
            break
        if targets:
            time.sleep(0.5)


def restore(node):
    waiting, failures = [], []
    for entry in entries(node):
        # One unreachable balancer must not keep the others without the node.
        try:
            (_, admin), _ = state_of(entry)
            if admin & MAINTENANCE:
                log(f"{'/'.join(entry)}: under maintenance, left alone")
                continue
            if admin & FORCED_DRAIN:
                set_state(entry, "ready")
            waiting.append(entry)
        except TrafficError as error:
            failures.append(str(error))

    deadline = time.monotonic() + seconds("IDENTITY_RESTORE_SECONDS", 40)
    while waiting:
        pending = []
        for entry in waiting:
            try:
                ready = state_of(entry)[0] == (RUNNING, 0)
            except TrafficError:
                ready = False
            if ready:
                log(f"{'/'.join(entry)}: receiving traffic")
            else:
                pending.append(entry)
        waiting = pending
        if waiting and time.monotonic() >= deadline:
            failures += [f"{'/'.join(entry)} is not healthy yet" for entry in waiting]
            break
        if waiting:
            time.sleep(1)
    if failures:
        raise TrafficError("; ".join(failures))


def status(node):
    for entry in entries(node):
        (operational, admin), known = state_of(entry)
        if admin & MAINTENANCE:
            state = "maintenance"
        elif admin & FORCED_DRAIN:
            state = "draining"
        else:
            state = "available" if operational == RUNNING else "unhealthy"
        others = [name for name, value in known.items() if name != entry[2] and value == (RUNNING, 0)]
        log(f"{'/'.join(entry)}: {state}; other servers available: {', '.join(others) or 'none'}")


def main():
    actions = {"drain": drain, "restore": restore, "status": status}
    if len(sys.argv) != 3 or sys.argv[1] not in actions:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        actions[sys.argv[1]](sys.argv[2])
    except TrafficError as error:
        print(f"[traffic] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
