"""internet-facing-alb-name-resolves-to-exactly-its-node-interface-addresses."""
from __future__ import annotations

import base64
import io
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "internet-facing-alb-name-resolves-to-exactly-its-node-interface-addresses"
GROUP = "load-balancer-dns"
SERVICES = ["elbv2"]

_SCENARIO = "elbv2-regional-dns-name"
_TAG = [{"Key": "sim2real", "Value": _SCENARIO}]

# The relay sends one DNS message over TCP to the resolver Lambda configures for the function and
# hands back the raw reply; it never interprets the answer.
_FORWARDER = r'''
import base64
import socket


def _resolver():
    with open("/etc/resolv.conf") as conf:
        for row in conf:
            words = row.split()
            if len(words) > 1 and words[0] == "nameserver":
                return words[1]
    return None


def _exactly(conn, count):
    data = b""
    while len(data) < count:
        piece = conn.recv(count - len(data))
        if not piece:
            raise ConnectionError("peer closed after %d of %d bytes" % (len(data), count))
        data += piece
    return data


def handler(event, context):
    try:
        host = _resolver()
        if host is None:
            return {"ok": False, "error": "resolv.conf names no nameserver"}
        wire = base64.b64decode(event["query"])
        conn = socket.create_connection((host, 53), timeout=5)
        try:
            conn.settimeout(5)
            conn.sendall(len(wire).to_bytes(2, "big") + wire)
            length = int.from_bytes(_exactly(conn, 2), "big")
            answer = _exactly(conn, length)
        finally:
            conn.close()
        return {"ok": True, "reply": base64.b64encode(answer).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _bundle(src: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", src)
    return out.getvalue()


def _relay_function(ctx) -> str:
    """A function outside any VPC, its role carrying only the trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-elbdns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Description="sim2real dns relay", Tags=_TAG,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-elbdns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # IAM exposes no read saying a new role is assumable, so the first use is retried.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _bundle(_FORWARDER)}, Timeout=30, MemorySize=128,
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


def _encode_a(name: str) -> tuple[int, bytes]:
    """A recursion-desired A query for ``name``: (message id, bytes)."""
    ident = secrets.randbits(16)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")
    )
    header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    return ident, header + labels + b"\x00" + struct.pack(">HH", 1, 1)


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """The name at ``pos``, compression pointers followed, and the offset just past it."""
    parts, resume, jumps = [], None, 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            if resume is None:
                resume = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            assert jumps < 32, "the reply's name compression pointers form a loop"
            continue
        if length == 0:
            return ".".join(parts).lower() + ".", (pos + 1 if resume is None else resume)
        parts.append(msg[pos + 1:pos + 1 + length].decode("latin-1"))
        pos += 1 + length


def _section(msg: bytes, pos: int, count: int) -> tuple[list[dict], int]:
    rows = []
    for _ in range(count):
        owner, pos = _read_name(msg, pos)
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        rdata = msg[pos:pos + rdlen]
        value = ".".join(str(b) for b in rdata) if rtype == 1 and rdlen == 4 else None
        rows.append({"name": owner, "type": rtype, "ttl": ttl, "value": value})
        pos += rdlen
    return rows, pos


def _decode(msg: bytes) -> dict:
    ident, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qdcount):
        _, pos = _read_name(msg, pos)
        pos += 4
    answers, _ = _section(msg, pos, ancount)
    return {"id": ident, "qr": bool(flags & 0x8000), "rcode": flags & 0xF, "answers": answers}


def _resolve(ctx, lam, fn: str, name: str) -> dict:
    """Send one A query for ``name`` through the relay; the exchange is logged either way."""
    ident, query = _encode_a(name)
    reply = None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the relay function raised: {body!r}"
        assert body["ok"], f"the relay could not exchange the query for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="elbv2")
    parsed = _decode(reply)
    assert parsed["id"] == ident and parsed["qr"], f"the reply does not answer the query: {parsed!r}"
    return parsed


def _node_addresses(ec2, lb_arn: str) -> list[str]:
    """Public IPv4 addresses of the load balancer's own node interfaces; None for one without."""
    marker = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "description", "Values": [marker]}])
    return [eni.get("Association", {}).get("PublicIp")
            for page in pages for eni in page["NetworkInterfaces"]]


def _converged(ask, ec2, lb_arn: str, name: str, budget_s: float = 300.0) -> tuple[dict, list]:
    """Poll until name answers addresses and every node interface holds a public address."""
    deadline = time.monotonic() + budget_s
    while True:
        reply = ask(name)
        nodes = _node_addresses(ec2, lb_arn)
        answered = sorted(a["value"] for a in reply["answers"] if a["type"] == 1)
        if (reply["rcode"] == 0 and answered and nodes and all(nodes)
                and answered == sorted(nodes)):
            return reply, nodes
        assert time.monotonic() < deadline, (
            f"{name!r} never answered exactly the node interface addresses within {budget_s}s; "
            f"last answered {answered!r} (rcode {reply['rcode']}), interfaces hold {nodes!r}"
        )
        time.sleep(2)


def _delete_load_balancer(elbv2, ec2, lb_arn: str, budget_s: float = 600.0) -> None:
    """Delete the load balancer and wait until its node interfaces are released too."""
    marker = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    deadline = time.monotonic() + budget_s
    while ec2.describe_network_interfaces(
            Filters=[{"Name": "description", "Values": [marker]}])["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted load balancer's interfaces remain after {budget_s}s")
        time.sleep(2)


def _delete_group(ec2, group_id: str) -> None:
    """Delete the security group, waiting out interfaces that still hold it."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An internet-facing load balancer's DNS name resolves to exactly the public addresses of its
    node interfaces, so clients reach only nodes the load balancer runs, with a TTL of at most 60 s.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    lam = ctx.client("lambda")
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the region network offers zones {zones!r}; two are needed"

    fn = _relay_function(ctx)

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-elbdns-sg-"), Description="sim2real no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group_id))

    lb = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-dr-"), Type="application", Scheme="internet-facing",
        Subnets=[net.subnets[z] for z in zones], SecurityGroups=[group_id], Tags=_TAG,
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_load_balancer(elbv2, ec2, lb_arn))
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    dns_name = lb["DNSName"].lower().rstrip(".")
    reply, nodes = _converged(lambda name: _resolve(ctx, lam, fn, name), ec2, lb_arn, dns_name)

    assert len(set(nodes)) == len(nodes), f"two node interfaces share an address: {nodes!r}"
    assert all(a["type"] == 1 for a in reply["answers"]), (
        f"the A query for {dns_name!r} was answered with other record types: {reply['answers']!r}"
    )
    assert all(a["name"] == dns_name + "." for a in reply["answers"]), (
        f"an answer carries another owner than {dns_name!r}: {reply['answers']!r}"
    )
    assert all(a["ttl"] <= 60 for a in reply["answers"]), (
        f"an answer TTL exceeds 60 seconds: {reply['answers']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
