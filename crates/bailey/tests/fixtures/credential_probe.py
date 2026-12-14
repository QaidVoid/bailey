"""Local credential upstreams, their target and hook, and the run's own diagnostics."""

import ctypes
import errno
import fcntl
import http.client
import http.server
import json
import os
from contextlib import ExitStack
from pathlib import Path
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
from urllib.parse import urlsplit


def inspect_broker(parent, snapshot, read):
    """Only a single, stable child can supply evidence for this run."""
    def match():
        matches = [
            (pid, identity) for pid, ppid, name, identity in snapshot()
            if ppid == parent and name == "bailey-broker"
        ]
        if len(matches) != 1:
            raise RuntimeError(f"expected one broker for Bailey {parent}, got {matches}")
        return matches[0]

    try:
        before = match()
        evidence = read(before[0])
        if match() != before:
            raise RuntimeError("broker changed during inspection")
    except OSError as error:
        raise RuntimeError("lost the broker during inspection") from error
    return evidence


def check_bindings(records, observations, env_value, fd_value):
    """An unreadable field cannot establish absence or excuse a visible leak."""
    assert env_value != fd_value
    assert records == {
        "cred.test": {
            "path": "/ok", "authorization": "Bearer " + env_value, "x-api-key": None,
        },
        "cred2.test": {
            "path": "/ok", "authorization": None, "x-api-key": fd_value,
        },
    }, records
    for field in observations:
        if field is not None:
            assert env_value.encode() not in field, "environment credential leaked"
            assert fd_value.encode() not in field, "descriptor credential leaked"
    return True if len(observations) == 4 and None not in observations else None


def finish(report, wait):
    """The target must stay alive until both the report and inspection finish."""
    report()
    if not wait(30):
        raise TimeoutError("broker inspection did not finish")


def children(parent):
    rows = []
    for pid in Path(f"/proc/{parent}/task/{parent}/children").read_text().split():
        stat = Path(f"/proc/{pid}/stat").read_text()
        name, _, tail = stat.partition("(")[2].rpartition(")")
        fields = tail.split()
        # Field 22 is the start time. A reused PID is not the same broker.
        if fields[0] not in ("Z", "X"):
            rows.append((int(pid), int(fields[1]), name, fields[19]))
    return rows


def read_broker(pid):
    try:
        environment = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        # The broker sets PR_SET_DUMPABLE to zero before accepting requests.
        environment = None
    listing = None
    try:
        result = subprocess.run(
            ["/usr/bin/ps", "ewww", "-q", str(pid), "-o", "pid=", "-o", "args="],
            capture_output=True, timeout=10,
        )
        fields = result.stdout.split(maxsplit=1)
        if result.returncode == 0 and len(fields) == 2 and fields[0] == str(pid).encode():
            listing = result.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return environment, listing


def require_closed_descriptor():
    try:
        os.fstat(77)
    except OSError as error:
        if error.errno != errno.EBADF:
            raise
    else:
        raise AssertionError("descriptor 77 is open")


def observe():
    require_closed_descriptor()
    assert "BAILEY_TEST_SECRET" not in os.environ
    return b"\0".join(key + b"=" + value for key, value in os.environb.items())


def request(host, path="/ok", *, tls=True, headers=None):
    proxy = urlsplit(os.environ["HTTPS_PROXY"])
    if tls:
        connection = http.client.HTTPSConnection(
            proxy.hostname, proxy.port, timeout=20, context=ssl.create_default_context()
        )
        connection.set_tunnel(host, 443, headers={"Host": host + ":443"})
    else:
        connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=20)
        path = f"http://{host}:443{path}"
    try:
        connection.request("GET", path, headers={"Host": host + ":443", **(headers or {})})
        response = connection.getresponse()
        return {"status": response.status, "payload": response.read().decode()}
    finally:
        connection.close()


def target():
    report = {
        "environment": observe().hex(),
        "cred": request("cred.test", headers={"Authorization": "attacker-value"}),
        "cred2": request("cred2.test"),
        "private": request("cred.test", "/private"),
        "cleartext": request("cred.test", tls=False),
    }

    def released(timeout):
        ready, _, _ = select.select([0], [], [], timeout)
        return ready and os.read(0, 1) == b"1"

    finish(lambda: print("CREDREPORT " + json.dumps(report), flush=True), released)


UPSTREAMS = {"10.0.0.7": "cred.test", "10.0.0.8": "cred2.test"}


def private_network(root):
    libc = ctypes.CDLL(None, use_errno=True)
    ms_private, ms_rec = 0x40000, 0x8000
    if libc.mount(None, b"/", None, ms_private | ms_rec, None) != 0:
        raise OSError(ctypes.get_errno(), "remount private")
    if libc.mount(b"tmpfs", b"/etc", b"tmpfs", 0, None) != 0:
        raise OSError(ctypes.get_errno(), "mount private /etc")
    names = "".join(f"{address} {host}\n" for address, host in UPSTREAMS.items())
    Path("/etc/hosts").write_text("127.0.0.1 localhost\n" + names)
    Path("/etc/nsswitch.conf").write_text("hosts: files\n")
    Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\n")
    store = Path("/etc/ssl/certs/ca-certificates.crt")
    store.parent.mkdir(parents=True)
    store.write_bytes((root / "ca.pem").read_bytes())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock, 0x8914, struct.pack("16sH22x", b"lo", 0x41))
        for address in UPSTREAMS:
            fcntl.ioctl(sock, 0x8916, struct.pack(
                "16sH2s4s16x", b"lo", 2, b"\0\0", socket.inet_aton(address)
            ))


def record_request(records, address, path, headers):
    def header(name):
        values = headers.get_all(name, [])
        if len(values) == 1:
            return values[0]
        return values or None

    host = UPSTREAMS[address]
    records.setdefault(host, []).append({
        "path": path,
        "authorization": header("Authorization"),
        "x-api-key": header("x-api-key"),
    })
    return header("Host") in (host, host + ":443")


def serve(root, stack, records):
    class Served(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            address = self.server.server_address[0]
            if not record_request(records, address, self.path, self.headers):
                self.send_error(400, "Host does not match upstream")
                return
            self.send_response(200)
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b"upstream-ok\n")

        def log_message(self, *args):
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "leaf.pem", root / "leaf.key")
    for address in UPSTREAMS:
        server = stack.enter_context(http.server.HTTPServer((address, 443), Served))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)


def await_report(run, stderr):
    def abandoned(*args):
        raise TimeoutError("no target report")

    signal.signal(signal.SIGALRM, abandoned)
    signal.alarm(180)
    try:
        for line in run.stdout:
            if line.startswith(b"CREDREPORT "):
                return json.loads(line[len(b"CREDREPORT "):])
        raise RuntimeError(f"target exited without a report: {stderr.read_text()}")
    finally:
        signal.alarm(0)


def launch(bailey, root, env_value):
    work = root / "work"
    stderr = root / "stderr"
    with (root / "fd.txt").open("rb") as source, stderr.open("wb") as errors:
        require_closed_descriptor()
        os.dup2(source.fileno(), 77)
        try:
            run = subprocess.Popen(
                [bailey, "run", "-c", root / "bailey.toml", "/usr/bin/python3",
                 "-I", "-B", work / "credential_probe.py", "target"],
                cwd=work, pass_fds=(77,), env={**os.environ, "BAILEY_TEST_SECRET": env_value},
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, start_new_session=True,
            )
        finally:
            os.close(77)
    with run:
        release = b"0"
        try:
            report = await_report(run, stderr)
            broker = inspect_broker(run.pid, lambda: children(run.pid), read_broker)
            release = b"1"
        finally:
            try:
                run.communicate(release, timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(run.pid, signal.SIGKILL)
                run.wait()
                raise
    if run.returncode:
        raise RuntimeError(f"Bailey exited with {run.returncode}: {stderr.read_text()}")
    return report, broker, stderr.read_text()


def live(bailey, root):
    private_network(root)
    env_value = (root / "env.txt").read_text()
    fd_value = (root / "fd.txt").read_text()
    records = {}
    with ExitStack() as stack:
        serve(root, stack, records)
        report, broker, stderr = launch(bailey, root, env_value)
    target_env = bytes.fromhex(report.pop("environment"))
    hook_env = (root / "hook.env").read_bytes()
    observations = (target_env + b"\0" + json.dumps(report).encode(), hook_env, *broker)
    # A denied request reaching either upstream would add a second record.
    one_per_host = {host: row for host, (row,) in records.items()}
    complete = check_bindings(one_per_host, observations, env_value, fd_value)
    unavailable = []
    if complete is None:
        names = ("target", "hook", "broker environment", "process listing")
        unavailable = [name for name, value in zip(names, observations) if value is None]
    print(json.dumps({"target": report, "stderr": stderr, "unavailable": unavailable}))


if __name__ == "__main__":
    if sys.argv[1] == "target":
        target()
    elif sys.argv[1] == "hook":
        (Path(__file__).parent.parent / "hook.env").write_bytes(observe())
    else:
        live(sys.argv[1], Path(__file__).parent.parent)
