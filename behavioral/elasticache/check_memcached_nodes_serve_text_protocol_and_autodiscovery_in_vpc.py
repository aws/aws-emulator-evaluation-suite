"""memcached-nodes-serve-text-protocol-and-autodiscovery-in-vpc."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memcached-nodes-serve-text-protocol-and-autodiscovery-in-vpc"
GROUP = "memcached-protocol"
SERVICES = ["elasticache"]

_PORT = 11211
_NODE_TYPE = "cache.t3.micro"
_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_VALUES = {b"k": b"amber", b"q": b"cedar"}

# Runs inside the VPC. One TCP exchange per call: send bytes, read until a terminator or the
# peer closes, and hand the bytes back. Socket errors come back as data so the caller reports them.
_RELAY = '''
import base64
import socket
import struct


def _read_until(conn, ends):
    got = b""
    while not any(got.endswith(e) for e in ends):
        chunk = conn.recv(4096)
        if not chunk:
            break
        got += chunk
    return got


def handler(event, context):
    try:
        conn = socket.create_connection((event["ip"], event["port"]), timeout=5)
    except OSError as exc:
        return {"error": "connect: " + repr(exc)}
    try:
        conn.settimeout(5)
        data = base64.b64decode(event["send"])
        if event.get("framed"):
            conn.sendall(struct.pack("!H", len(data)) + data)
            head = conn.recv(2)
            if len(head) < 2:
                return {"error": "no length prefix"}
            want = struct.unpack("!H", head)[0]
            body = b""
            while len(body) < want:
                chunk = conn.recv(want - len(body))
                if not chunk:
                    break
                body += chunk
            return {"bytes": base64.b64encode(body).decode()}
        conn.sendall(data)
        ends = [base64.b64decode(e) for e in event["ends"]]
        return {"bytes": base64.b64encode(_read_until(conn, ends)).decode()}
    except OSError as exc:
        return {"error": "exchange: " + repr(exc)}
    finally:
        conn.close()
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": "sts:AssumeRole"}
    ],
}


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _undo(fn, *gone_codes: str):
    """A teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if _code(exc) not in gone_codes:
                raise

    return call


def _bounded(ctx, ceiling_s: float) -> float:
    """The wait allowed now: ``ceiling_s`` or what the runner has left, whichever is shorter."""
    left = ctx.time_left()
    if left is None:
        return ceiling_s
    return max(20.0, min(ceiling_s, left - 45.0))


def _poll(read, done, *, budget_s: float, label: str):
    """Read at once, then again with a growing pause, until ``done`` holds or the budget ends."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() + pause > stop:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _clear_log_group(logs, name: str, budget_s: float = 150.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if _code(exc) != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2.0)


def _cluster(ec, cluster_id: str):
    try:
        rows = ec.describe_cache_clusters(CacheClusterId=cluster_id, ShowCacheNodeInfo=True)
    except ClientError as exc:
        if _code(exc) == "CacheClusterNotFound":
            return None
        raise
    return rows["CacheClusters"][0]


def _remove_cluster(ctx, ec, cluster_id: str) -> None:
    """Delete the cluster once it has settled and wait until it reads absent."""
    settled = _poll(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is None or c["CacheClusterStatus"] in ("available", "deleting", "create-failed"),
        budget_s=_bounded(ctx, 1200.0),
        label=f"cache cluster {cluster_id} settling before deletion",
    )
    if settled is None:
        return
    if settled["CacheClusterStatus"] != "deleting":
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
        except ClientError as exc:
            if _code(exc) != "CacheClusterNotFound":
                raise
    _poll(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is None,
        budget_s=_bounded(ctx, 1200.0),
        label=f"cache cluster {cluster_id} deletion",
    )


def _remove_subnet_group(ec, name: str) -> None:
    """Delete the subnet group; a group still held by a deleting node is retried with backoff."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code(exc) == "CacheSubnetGroupNotFoundFault":
                return
            if _code(exc) != "CacheSubnetGroupInUse" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _remove_role(iam, role: str) -> None:
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_ROLE_POLICY)
    except ClientError as exc:
        if _code(exc) != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("relay.py", _RELAY)
    return out.getvalue()


def _relay_function(ctx, subnet_ids: list[str], group_id: str, tag: dict) -> str:
    """An in-VPC function that only relays bytes; its role holds the VPC execution policy."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-mcproto-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=[tag]
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"role ARN shape: {role_arn!r}"
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=_ROLE_POLICY)

    name = ctx.unique_name("sim2real-mcproto-fn-")
    ctx.on_cleanup(lambda n=name: _clear_log_group(logs, f"/aws/lambda/{n}"))
    pause = 2.0
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="relay.handler",
                Code={"ZipFile": _package()},
                Timeout=20,
                MemorySize=128,
                VpcConfig={"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]},
                Tags={tag["Key"]: tag["Value"]},
            )
            break
        except ClientError as exc:
            # IAM has no signal for when Lambda may assume the new role; retry its refusal.
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    ctx.on_cleanup(
        _undo(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    assert made["FunctionName"] == name, f"function created as {made['FunctionName']!r}"
    _poll(
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda state: state in ("Active", "Failed"),
        budget_s=_bounded(ctx, 600.0),
        label="the relay function leaving Pending",
    )
    state = lam.get_function_configuration(FunctionName=name)["State"]
    assert state == "Active", f"the relay function ended {state!r}"
    return name


def _invoke(ctx, name: str, event: dict) -> dict:
    lam = ctx.client("lambda")
    answer = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
    body = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"the relay raised: {body!r}"
    return body


def _talk(ctx, name: str, ip: str, data: bytes, *ends: bytes) -> bytes:
    """Send ``data`` to ``ip``:11211 from inside the VPC and return what came back."""
    body = _invoke(ctx, name, {
        "ip": ip, "port": _PORT, "send": base64.b64encode(data).decode(),
        "ends": [base64.b64encode(e).decode() for e in ends],
    })
    assert "bytes" in body, f"memcached exchange with {ip} failed: {body.get('error')!r}"
    return base64.b64decode(body["bytes"])


def _question(qid: int, host: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in host.rstrip(".").split("."))
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(
        "!HH", 1, 1
    )


def _read_name(msg: bytes, at: int) -> tuple[str, int]:
    """The dotted name at ``at`` (following compression pointers) and the offset after it."""
    parts: list[str] = []
    end = None
    for _ in range(64):
        size = msg[at]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = at + 2
            at = ((size & 0x3F) << 8) | msg[at + 1]
            continue
        if size == 0:
            return ".".join(parts).lower(), (end if end is not None else at + 1)
        parts.append(msg[at + 1:at + 1 + size].decode())
        at += 1 + size
    raise AssertionError("DNS name loops through too many pointers")


def _answers(msg: bytes) -> tuple[int, int, list[tuple[str, int, bytes]]]:
    """(id, rcode, [(owner, type, rdata)]) of a DNS reply."""
    qid, flags, qd, an = struct.unpack("!HHHH", msg[:8])
    at = 12
    for _ in range(qd):
        _, at = _read_name(msg, at)
        at += 4
    rows = []
    for _ in range(an):
        owner, at = _read_name(msg, at)
        rtype, _, _, size = struct.unpack("!HHIH", msg[at:at + 10])
        at += 10
        rdata = msg[at:at + size]
        if rtype == 5:
            rdata = _read_name(msg, at)[0].encode()
        rows.append((owner, rtype, rdata))
        at += size
    return qid, flags & 0x000F, rows


def _resolve(ctx, name: str, resolver: str, host: str, qid: int) -> set[str]:
    """The IPv4 addresses the VPC resolver gives ``host``, following its CNAME chain."""
    query = _question(qid, host)
    reply = None
    try:
        body = _invoke(ctx, name, {
            "ip": resolver, "port": 53, "framed": True, "send": base64.b64encode(query).decode(),
        })
        assert "bytes" in body, f"DNS lookup of {host} failed: {body.get('error')!r}"
        reply = base64.b64decode(body["bytes"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="elasticache")
    rid, rcode, rows = _answers(reply)
    assert rid == qid, f"DNS reply id {rid} for query {qid}"
    assert rcode == 0, f"the VPC resolver answered rcode {rcode} for {host}"
    owners = {host.lower()}
    for owner, rtype, rdata in rows:
        if rtype == 5 and owner in owners:
            owners.add(rdata.decode())
    return {str(ipaddress.IPv4Address(r)) for o, t, r in rows if t == 1 and o in owners}


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A two-node Memcached cluster answers the text protocol per node (set, get, version) and its
    configuration endpoint's `config get cluster` lists both nodes by host, address and port.
    """
    ec, ec2 = ctx.client("elasticache"), ctx.client("ec2")
    tag = {"Key": "sim2real", "Value": CHECK}
    net = ctx.network(private=True)
    zones = list(net.private_subnets)[:2]
    assert len(zones) == 2, f"two private subnets in distinct zones are needed, got {zones!r}"
    subnet_ids = [net.private_subnets[z] for z in zones]
    blocks = [
        ipaddress.ip_network(s["CidrBlock"])
        for s in ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
    ]

    subnet_group = ctx.unique_name("sim2real-mcproto-sng-")
    made = ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real memcached protocol group",
        SubnetIds=subnet_ids,
        Tags=[tag],
    )["CacheSubnetGroup"]
    ctx.on_cleanup(lambda n=subnet_group: _remove_subnet_group(ec, n))
    assert made["CacheSubnetGroupName"] == subnet_group, (
        f"subnet group named {made['CacheSubnetGroupName']!r}"
    )

    cluster_id = ctx.unique_name("sim2real-mcproto-")
    started = ec.create_cache_cluster(
        CacheClusterId=cluster_id,
        Engine="memcached",
        CacheNodeType=_NODE_TYPE,
        NumCacheNodes=2,
        Port=_PORT,
        AZMode="cross-az",
        PreferredAvailabilityZones=zones,
        CacheSubnetGroupName=subnet_group,
        SecurityGroupIds=[net.security_group_id],
        Tags=[tag],
    )["CacheCluster"]
    ctx.on_cleanup(lambda c=cluster_id: _remove_cluster(ctx, ec, c), holds_earlier=True)
    assert started["CacheClusterId"] == cluster_id, (
        f"cluster created as {started['CacheClusterId']!r}"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{ctx.region}:{ctx.account}:cluster:{cluster_id}",
        started.get("ARN", ""),
    ), f"cache cluster ARN shape: {started.get('ARN')!r}"

    relay = _relay_function(ctx, subnet_ids, net.security_group_id, tag)

    cluster = _poll(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is not None and c["CacheClusterStatus"] in ("available", "create-failed"),
        budget_s=_bounded(ctx, 1200.0),
        label=f"cache cluster {cluster_id} becoming available",
    )
    assert cluster["CacheClusterStatus"] == "available", (
        f"the cluster ended {cluster['CacheClusterStatus']!r}"
    )
    config = cluster["ConfigurationEndpoint"]
    assert config["Port"] == _PORT, f"configuration endpoint port {config['Port']!r}"
    cfg_labels = config["Address"].lower().split(".")
    assert cfg_labels[0] == cluster_id and cfg_labels[2] == "cfg", (
        f"configuration endpoint {config['Address']!r} is not <cluster>.<id>.cfg...."
    )
    nodes = sorted(cluster["CacheNodes"], key=lambda n: n["CacheNodeId"])
    assert [n["CacheNodeId"] for n in nodes] == ["0001", "0002"], (
        f"node ids are {[n['CacheNodeId'] for n in nodes]!r}"
    )
    hosts = [n["Endpoint"]["Address"].lower() for n in nodes]
    for node, host in zip(nodes, hosts):
        assert node["Endpoint"]["Port"] == _PORT, f"node {host} port {node['Endpoint']['Port']!r}"
        labels = host.split(".")
        assert labels[0] == cluster_id and labels[2] == node["CacheNodeId"], (
            f"node endpoint {host!r} is not <cluster>.<id>.{node['CacheNodeId']}...."
        )

    resolver = str(ipaddress.ip_network(net.cidr)[2])
    addresses = {}
    for qid, host in enumerate(hosts, start=0x5A01):
        found = _resolve(ctx, relay, resolver, host, qid)
        assert len(found) == 1, f"{host} resolved to {sorted(found)!r} inside the VPC"
        ip = found.pop()
        assert any(ipaddress.ip_address(ip) in b for b in blocks), (
            f"{host} resolved to {ip}, outside the group's subnets {blocks!r}"
        )
        addresses[host] = ip
    assert len(set(addresses.values())) == 2, f"both nodes share an address: {addresses!r}"
    via_config = _resolve(ctx, relay, resolver, config["Address"], 0x5A10)
    assert via_config and via_config <= set(addresses.values()), (
        f"configuration endpoint resolved to {sorted(via_config)!r}, nodes are {addresses!r}"
    )

    pairs = list(zip((addresses[h] for h in hosts), _VALUES.items()))
    for ip, (key, value) in pairs:
        stored = _talk(ctx, relay, ip, b"set " + key + b" 0 60 5\r\n" + value + b"\r\n", b"\r\n")
        assert stored == b"STORED\r\n", f"set {key!r} on {ip} answered {stored!r}"
    for ip, (key, value) in pairs:
        fetched = _talk(ctx, relay, ip, b"get " + key + b"\r\n", b"END\r\n")
        assert fetched == b"VALUE " + key + b" 0 5\r\n" + value + b"\r\nEND\r\n", (
            f"get {key!r} on {ip} answered {fetched!r}"
        )
    # Memcached nodes do not replicate: each node holds no copy of the other's key.
    for (ip, _), (_, (key, _)) in zip(pairs, reversed(pairs)):
        elsewhere = _talk(ctx, relay, ip, b"get " + key + b"\r\n", b"END\r\n")
        assert elsewhere == b"END\r\n", f"get {key!r} on {ip} answered {elsewhere!r}"
    for ip, _ in pairs:
        banner = _talk(ctx, relay, ip, b"version\r\n", b"\r\n")
        shown = re.fullmatch(rb"VERSION (\S+)\r\n", banner)
        assert shown, f"version on {ip} answered {banner!r}"
        assert shown.group(1).decode() == cluster["EngineVersion"], (
            f"{ip} reports {shown.group(1)!r}, the cluster runs {cluster['EngineVersion']!r}"
        )

    target = sorted(via_config)[0]
    # A node that has just turned available can answer an empty END before its listing is written.
    listing = _poll(
        lambda: _talk(ctx, relay, target, b"config get cluster\r\n", b"END\r\n"),
        lambda r: r != b"END\r\n",
        budget_s=_bounded(ctx, 300.0),
        label="config get cluster returning the node listing",
    )
    framed = re.fullmatch(rb"CONFIG cluster 0 (\d+)\r\n(.*)\r\nEND\r\n", listing, re.S)
    assert framed, f"config get cluster answered {listing!r}"
    payload = framed.group(2)
    assert int(framed.group(1)) == len(payload), (
        f"header announced {framed.group(1)!r} bytes, payload has {len(payload)}"
    )
    lines = re.fullmatch(rb"(\d+)\n(\S+(?: \S+)*)\n", payload)
    assert lines, f"configuration payload {payload!r} is not '<version>\\n<nodes>\\n'"
    entries = [e.decode().split("|") for e in lines.group(2).split(b" ")]
    assert all(len(e) == 3 for e in entries), f"node entries {entries!r}"
    assert [e[0].lower() for e in entries] == sorted(hosts), (
        f"listed hosts {[e[0] for e in entries]!r}, expected {sorted(hosts)!r} in name order"
    )
    assert {e[0].lower(): e[1] for e in entries} == addresses, (
        f"listed addresses {entries!r} differ from the resolved {addresses!r}"
    )
    assert [e[2] for e in entries] == [str(_PORT), str(_PORT)], f"listed ports {entries!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
