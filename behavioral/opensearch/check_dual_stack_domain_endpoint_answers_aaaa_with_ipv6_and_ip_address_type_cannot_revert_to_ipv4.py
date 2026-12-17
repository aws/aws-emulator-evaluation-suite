"""dual-stack-domain-endpoint-answers-aaaa-with-ipv6-and-ip-address-type-cannot-revert-to-ipv4."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dual-stack-domain-endpoint-answers-aaaa-with-ipv6-and-ip-address-type-cannot-revert-to-ipv4"
GROUP = "domain-endpoint-dns"
SERVICES = ["opensearch"]

_SCENARIO = "os-dual-stack-dns"
_ENGINE_VERSION = "OpenSearch_2.19"
_ENDPOINT_CAP_S = 1500.0
_ANSWER_CAP_S = 300.0

_REFUSED = (
    "ValidationException",
    "Domains in dualstack mode are not allowed to change IP Address Type",
)

_TYPE_A, _TYPE_CNAME, _TYPE_AAAA = 1, 5, 28

_RELAY_SRC = r'''
import base64
import socket


def _resolver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def _take(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        server = _resolver()
        if server is None:
            return {"ok": False, "error": "no nameserver in resolv.conf"}
        msg = base64.b64decode(event["query"])
        sock = socket.create_connection((server, 53), timeout=5)
        try:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_take(sock, 2), "big")
            reply = _take(sock, size)
        finally:
            sock.close()
        return {"ok": True, "reply": base64.b64encode(reply).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete the log group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: the cap, bounded by the run's remaining time less 5 seconds."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _vantage(ctx) -> str:
    """A function outside any VPC, its role holding only a trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-osdns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Description="sim2real relay role", Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-osdns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A new role is not assumable at once and no read reports when it is, so creation retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_RELAY_SRC)}, Timeout=30, MemorySize=128,
                Tags={"sim2real": _SCENARIO},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn


def _encode(name: str, qtype: int) -> tuple[int, bytes]:
    """A recursive query for ``name``: (transaction id, message)."""
    qid = secrets.randbits(16)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
    ) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)


def _name_at(msg: bytes, off: int) -> tuple[str, int]:
    """The name at ``off``, compression pointers followed, and the offset after it."""
    labels, after, hops = [], None, 0
    while True:
        size = msg[off]
        if size & 0xC0 == 0xC0:
            if after is None:
                after = off + 2
            off = ((size & 0x3F) << 8) | msg[off + 1]
            hops += 1
            assert hops < 32, "a DNS name compression pointer loops"
            continue
        if size == 0:
            return ".".join(labels).lower() + ".", (off + 1 if after is None else after)
        labels.append(msg[off + 1:off + 1 + size].decode("latin-1"))
        off += 1 + size


def _decode(msg: bytes) -> dict:
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        _, off = _name_at(msg, off)
        off += 4
    answers = []
    for _ in range(an):
        name, off = _name_at(msg, off)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        raw = msg[off:off + size]
        if rtype == _TYPE_A:
            data = str(ipaddress.IPv4Address(raw))
        elif rtype == _TYPE_AAAA:
            data = str(ipaddress.IPv6Address(raw))
        elif rtype == _TYPE_CNAME:
            data = _name_at(msg, off)[0]
        else:
            data = None
        answers.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
        off += size
    return {"id": qid, "rcode": flags & 0xF, "answers": answers}


def _ask(ctx, lam, fn: str, name: str, qtype: int) -> dict:
    """One query through the relay; the query and its reply are logged, answered or not."""
    qid, query = _encode(name, qtype)
    reply = None
    try:
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed to run: {body!r}"
        assert body["ok"], f"the relay could not exchange the query for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="opensearch")
    parsed = _decode(reply)
    assert parsed["id"] == qid, f"reply id {parsed['id']} answers another query than {qid}"
    return parsed


def _poll(ctx, probe, done, what: str, cap_s: float):
    timeout = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout
    delay = 2.0
    while True:
        last = probe()
        if done(last):
            return last
        assert time.monotonic() < deadline, f"{what} within {timeout:.0f}s; last read {last!r}"
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _error(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success is a failure of the check."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call was accepted, expected a refusal")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A dual-stack domain's version 2 endpoint answers AAAA with IPv6 and A with IPv4 addresses,
    and its IP address type cannot be changed back to IPv4.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/vpc.html
    """
    osc = ctx.client("opensearch")
    lam = ctx.client("lambda")
    fn = _vantage(ctx)

    domain = ctx.unique_name("sim2real-osd-").lower()
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:ESHttp*",
            "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{domain}/*",
        }],
    }
    osc.create_domain(
        DomainName=domain, EngineVersion=_ENGINE_VERSION, IPAddressType="dualstack",
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        AccessPolicies=json.dumps(policy),
        TagList=[{"Key": "sim2real", "Value": _SCENARIO}],
    )
    ctx.on_cleanup(_teardown(lambda: osc.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))

    status = _poll(
        ctx, lambda: osc.describe_domain(DomainName=domain)["DomainStatus"],
        lambda st: bool(st.get("EndpointV2")),
        f"the dual-stack domain never published its version 2 endpoint", _ENDPOINT_CAP_S,
    )
    assert status["IPAddressType"] == "dualstack", (
        f"the domain reports IPAddressType {status['IPAddressType']!r}, expected 'dualstack'"
    )
    host = status["EndpointV2"]
    mismatch = ctx.published_url_mismatch(f"https://{host}", labels=("aos", ctx.region, "on", "aws"))  # tls: the URL only carries the host to the host-form grader; nothing connects
    assert mismatch is None, f"the version 2 endpoint {host!r} is wrong: {mismatch}"

    aaaa = _poll(
        ctx, lambda: _ask(ctx, lam, fn, host, _TYPE_AAAA),
        lambda ans: ans["rcode"] == 0 and any(a["type"] == _TYPE_AAAA for a in ans["answers"]),
        f"no AAAA answer for the version 2 endpoint {host!r}", _ANSWER_CAP_S,
    )
    v6 = [ipaddress.IPv6Address(a["data"]) for a in aaaa["answers"] if a["type"] == _TYPE_AAAA]
    assert all(addr.ipv4_mapped is None for addr in v6), (
        f"an AAAA answer is an IPv4-mapped address, not an IPv6 one: {[str(a) for a in v6]!r}"
    )
    v4 = _poll(
        ctx, lambda: _ask(ctx, lam, fn, host, _TYPE_A),
        lambda ans: ans["rcode"] == 0 and any(a["type"] == _TYPE_A for a in ans["answers"]),
        f"no A answer for the version 2 endpoint {host!r}", _ANSWER_CAP_S,
    )
    v4_addrs = [ipaddress.IPv4Address(a["data"]) for a in v4["answers"] if a["type"] == _TYPE_A]
    assert v4_addrs, f"the A answer holds no IPv4 address: {v4['answers']!r}"

    got = _error(lambda: osc.update_domain_config(DomainName=domain, IPAddressType="ipv4"))
    assert got == _REFUSED, f"the change to IPv4 was answered {got!r}, expected {_REFUSED!r}"
    after = osc.describe_domain(DomainName=domain)["DomainStatus"]
    assert after["IPAddressType"] == "dualstack", (
        f"the refused change left IPAddressType {after['IPAddressType']!r}, expected 'dualstack'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
