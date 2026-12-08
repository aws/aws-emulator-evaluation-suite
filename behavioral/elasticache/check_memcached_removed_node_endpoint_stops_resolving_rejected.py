"""memcached-removed-node-endpoint-stops-resolving-rejected."""
from __future__ import annotations

import base64
import io
import ipaddress
import itertools
import json
import re
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memcached-removed-node-endpoint-stops-resolving-rejected"
GROUP = "endpoint-dns"
SERVICES = ["elasticache"]

_NODE_TYPE = "cache.t3.micro"
_VPC_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_RCODE_NOERROR = 0
_RCODE_NXDOMAIN = 3
_QTYPE_A = 1
_QUERY_IDS = itertools.count(0x2A10)

# Deployed into the VPC: it forwards one DNS message over TCP and hands back the reply bytes,
# reporting a socket failure as a value instead of raising.
_FORWARDER = '''
import base64
import socket
import struct


def handler(event, context):
    payload = base64.b64decode(event["message"])
    try:
        conn = socket.create_connection((event["resolver"], 53), timeout=4)
        try:
            conn.settimeout(4)
            conn.sendall(struct.pack("!H", len(payload)) + payload)
            stream = conn.makefile("rb")
            head = stream.read(2)
            if len(head) != 2:
                return {"failure": "connection closed before the length prefix"}
            (length,) = struct.unpack("!H", head)
            body = stream.read(length)
            if len(body) != length:
                return {"failure": "short reply: %d of %d bytes" % (len(body), length)}
            return {"answer": base64.b64encode(body).decode("ascii")}
        finally:
            conn.close()
    except OSError as err:
        return {"failure": repr(err)}
'''

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _err(exc) in not_found:
                return
            raise

    return run_undo


def _window(ctx, cap_s: float) -> float:
    """``cap_s``, shortened to what the runner still allows when it says."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 30.0))


def _wait_for(read, ok, *, budget_s: float, what: str, start_s: float = 2.0, top_s: float = 30.0):
    """Read until ``ok(value)``, backing off from ``start_s`` to ``top_s``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = start_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(top_s, pause * 1.6)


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
                if _err(exc) != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _question(name: str, qid: int) -> bytes:
    """A recursion-desired A query for ``name``."""
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
    )
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + qname + b"\x00" + struct.pack("!HH", _QTYPE_A, 1)


def _name_at(msg: bytes, pos: int) -> tuple[str, int]:
    """The domain name starting at ``pos`` and the offset just past it, following pointers."""
    labels: list[str] = []
    resume = None
    jumps = 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if resume is None:
                resume = pos + 2
            jumps += 1
            assert jumps <= 20, "the reply's compression pointers loop"
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            continue
        if size == 0:
            return ".".join(labels), (resume if resume is not None else pos + 1)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _decode(msg: bytes) -> dict:
    """The reply's id, rcode and the A addresses in its answer section."""
    qid, flags, n_q, n_an, _n_ns, _n_ar = struct.unpack("!HHHHHH", msg[:12])
    pos = 12
    for _ in range(n_q):
        _, pos = _name_at(msg, pos)
        pos += 4
    addresses: set[str] = set()
    for _ in range(n_an):
        _, pos = _name_at(msg, pos)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", msg[pos : pos + 10])
        pos += 10
        if rtype == _QTYPE_A and rdlen == 4:
            addresses.add(str(ipaddress.IPv4Address(msg[pos : pos + 4])))
        pos += rdlen
    return {"id": qid, "rcode": flags & 0x000F, "addresses": addresses}


def _lookup(ctx, probe: dict, name: str) -> dict:
    """Ask the VPC resolver for ``name`` through the in-VPC function; the exchange is logged."""
    qid = next(_QUERY_IDS) & 0xFFFF
    query = _question(name, qid)
    reply = None
    try:
        out = probe["lam"].invoke(
            FunctionName=probe["fn"],
            Payload=json.dumps(
                {"message": base64.b64encode(query).decode("ascii"), "resolver": probe["resolver"]}
            ).encode(),
        )
        body = json.loads(out["Payload"].read())
        assert not out.get("FunctionError"), f"the forwarding function errored: {body!r}"
        assert "answer" in body, f"no DNS reply for {name}: {body.get('failure')!r}"
        reply = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="elasticache")
    parsed = _decode(reply)
    assert parsed["id"] == qid, f"reply id {parsed['id']!r} does not match query id {qid!r}"
    return parsed


def _cluster(ec, cluster_id: str):
    """The cluster with node detail, or None once it is gone."""
    try:
        found = ec.describe_cache_clusters(CacheClusterId=cluster_id, ShowCacheNodeInfo=True)
    except ClientError as exc:
        if _err(exc) == "CacheClusterNotFound":
            return None
        raise
    return found["CacheClusters"][0]


def _drop_cluster(ctx, ec, cluster_id: str) -> None:
    """Delete the cluster and wait until it no longer exists."""
    # A cluster still creating or modifying refuses the delete, so wait for a settled status.
    current = _wait_for(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is None or c["CacheClusterStatus"] in ("available", "deleting"),
        budget_s=_window(ctx, 900.0),
        what=f"cache cluster {cluster_id} settling before its delete",
    )
    if current is None:
        return
    if current["CacheClusterStatus"] != "deleting":
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
        except ClientError as exc:
            if _err(exc) != "CacheClusterNotFound":
                raise
    _wait_for(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is None,
        budget_s=_window(ctx, 900.0),
        what=f"deletion of cache cluster {cluster_id}",
    )


def _drop_subnet_group(ec, name: str) -> None:
    """Delete the subnet group, waiting out a cluster that still holds it."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
            return
        except ClientError as exc:
            code = _err(exc)
            if code == "CacheSubnetGroupNotFoundFault":
                return
            if code != "CacheSubnetGroupInUse" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(30.0, pause * 2)


def _drop_role(iam, role: str) -> None:
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_EXEC_POLICY)
    except ClientError as exc:
        if _err(exc) != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _forwarder_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forwarder.py", _FORWARDER)
    return buf.getvalue()


def _deploy_forwarder(ctx, net, subnet_ids: list[str], tag: dict) -> dict:
    """An in-VPC function whose role carries only the VPC-access execution policy."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-mcdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[tag],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"role ARN has an unexpected shape: {role_arn!r}"
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_EXEC_POLICY)

    fn = ctx.unique_name("sim2real-mcdns-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    code = _forwarder_zip()
    pause = 2.0
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=role_arn,
                Handler="forwarder.handler",
                Code={"ZipFile": code},
                Timeout=15,
                MemorySize=128,
                VpcConfig={"SubnetIds": subnet_ids, "SecurityGroupIds": [net.security_group_id]},
                Tags={tag["Key"]: tag["Value"]},
            )
            break
        except ClientError as exc:
            # A new role and its policy attachment take a while before Lambda can assume it.
            if _err(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(20.0, pause * 1.7)
    ctx.on_cleanup(
        _teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException")
    )
    assert created["FunctionName"] == fn, f"function created as {created['FunctionName']!r}"
    return {"lam": lam, "fn": fn}


def _node_map(cluster: dict) -> dict:
    """Node id to (endpoint host, availability zone)."""
    return {
        n["CacheNodeId"]: (n["Endpoint"]["Address"].lower(), n["CustomerAvailabilityZone"])
        for n in cluster.get("CacheNodes", [])
        if n.get("Endpoint")
    }


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Once a node is removed from a Memcached cluster its node endpoint answers NXDOMAIN in the VPC,
    while the kept node still answers its address and the configuration endpoint answers only it.
    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Endpoints.html
    """
    ec, ec2 = ctx.client("elasticache"), ctx.client("ec2")
    tag = {"Key": "sim2real", "Value": CHECK}
    net = ctx.network(private=True)
    zones = list(net.private_subnets)[:2]
    assert len(zones) == 2, f"expected two private subnets in distinct zones, got {zones!r}"
    subnet_ids = [net.private_subnets[z] for z in zones]
    described = ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
    zone_cidr = {s["AvailabilityZone"]: ipaddress.ip_network(s["CidrBlock"]) for s in described}
    assert set(zone_cidr) == set(zones), f"subnet zones {sorted(zone_cidr)!r} != {zones!r}"

    group = ctx.unique_name("sim2real-mcdns-sng-")
    made = ec.create_cache_subnet_group(
        CacheSubnetGroupName=group,
        CacheSubnetGroupDescription="sim2real memcached node endpoint resolution",
        SubnetIds=subnet_ids,
        Tags=[tag],
    )["CacheSubnetGroup"]
    ctx.on_cleanup(lambda g=group: _drop_subnet_group(ec, g))
    assert made["CacheSubnetGroupName"] == group, f"subnet group is {made['CacheSubnetGroupName']!r}"

    cluster_id = ctx.unique_name("sim2real-mcdns-")
    started = ec.create_cache_cluster(
        CacheClusterId=cluster_id,
        Engine="memcached",
        CacheNodeType=_NODE_TYPE,
        NumCacheNodes=2,
        AZMode="cross-az",
        PreferredAvailabilityZones=zones,
        CacheSubnetGroupName=group,
        SecurityGroupIds=[net.security_group_id],
        Tags=[tag],
    )["CacheCluster"]
    ctx.on_cleanup(lambda c=cluster_id: _drop_cluster(ctx, ec, c))
    assert started["CacheClusterId"] == cluster_id, f"cluster id is {started['CacheClusterId']!r}"
    assert started["CacheClusterStatus"] == "creating", (
        f"a new cluster reported {started['CacheClusterStatus']!r}, expected 'creating'"
    )

    probe = _deploy_forwarder(ctx, net, subnet_ids, tag)
    probe["resolver"] = str(ipaddress.ip_network(net.cidr)[2])
    _wait_for(
        lambda: probe["lam"].get_function_configuration(FunctionName=probe["fn"])["State"],
        lambda s: s == "Active",
        budget_s=_window(ctx, 600.0),
        what="the forwarding function becoming Active",
    )

    ready = _wait_for(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is not None and c["CacheClusterStatus"] == "available",
        budget_s=_window(ctx, 1200.0),
        what=f"cache cluster {cluster_id} becoming available",
    )
    nodes = _node_map(ready)
    assert sorted(nodes) == ["0001", "0002"], f"node ids are {sorted(nodes)!r}"
    config_host = ready["ConfigurationEndpoint"]["Address"].lower()
    kept_id, gone_id = "0001", "0002"

    before = {}
    for node_id, (host, zone) in sorted(nodes.items()):
        res = _wait_for(
            lambda h=host: _lookup(ctx, probe, h),
            lambda r: r["rcode"] == _RCODE_NOERROR and r["addresses"],
            budget_s=_window(ctx, 300.0),
            what=f"an A answer for node {node_id}",
        )
        assert len(res["addresses"]) == 1, f"node {node_id} answered {res['addresses']!r}"
        (addr,) = res["addresses"]
        assert zone in zone_cidr and ipaddress.ip_address(addr) in zone_cidr[zone], (
            f"node {node_id} in {zone!r} answered {addr!r}, outside its subnet {zone_cidr.get(zone)!r}"
        )
        before[node_id] = addr
    assert len(set(before.values())) == 2, f"both nodes answered one address: {before!r}"

    cfg = _wait_for(
        lambda: _lookup(ctx, probe, config_host),
        lambda r: r["rcode"] == _RCODE_NOERROR and r["addresses"],
        budget_s=_window(ctx, 300.0),
        what="an A answer for the configuration endpoint",
    )
    assert cfg["addresses"] <= set(before.values()), (
        f"configuration endpoint answered {cfg['addresses']!r}, not only node addresses {before!r}"
    )

    shrunk = ec.modify_cache_cluster(
        CacheClusterId=cluster_id,
        NumCacheNodes=1,
        CacheNodeIdsToRemove=[gone_id],
        ApplyImmediately=True,
    )["CacheCluster"]
    assert shrunk["CacheClusterId"] == cluster_id, f"modify answered {shrunk['CacheClusterId']!r}"

    after = _wait_for(
        lambda: _cluster(ec, cluster_id),
        lambda c: c is not None
        and c["CacheClusterStatus"] == "available"
        and sorted(_node_map(c)) == [kept_id],
        budget_s=_window(ctx, 1200.0),
        what=f"cache cluster {cluster_id} settling with only node {kept_id}",
    )
    assert after["NumCacheNodes"] == 1, f"NumCacheNodes is {after['NumCacheNodes']!r}, expected 1"
    gone_host = nodes[gone_id][0]
    kept_host = nodes[kept_id][0]

    def _round() -> dict:
        return {
            "gone": _lookup(ctx, probe, gone_host),
            "kept": _lookup(ctx, probe, kept_host),
            "cfg": _lookup(ctx, probe, config_host),
        }

    final = _wait_for(
        _round,
        lambda r: r["gone"]["rcode"] == _RCODE_NXDOMAIN
        and r["cfg"]["addresses"] == {before[kept_id]},
        budget_s=_window(ctx, 600.0),
        what=f"node {gone_id} answering NXDOMAIN and the configuration endpoint only {kept_id}",
        top_s=15.0,
    )
    assert final["gone"]["rcode"] == _RCODE_NXDOMAIN and not final["gone"]["addresses"], (
        f"removed node {gone_id} answered rcode {final['gone']['rcode']!r} "
        f"with {final['gone']['addresses']!r}, expected NXDOMAIN and no address"
    )
    assert final["kept"]["rcode"] == _RCODE_NOERROR, (
        f"kept node {kept_id} answered rcode {final['kept']['rcode']!r}, expected NOERROR"
    )
    assert final["kept"]["addresses"] == {before[kept_id]}, (
        f"kept node {kept_id} answered {final['kept']['addresses']!r}, "
        f"expected its address before the removal {before[kept_id]!r}"
    )
    assert final["cfg"]["addresses"] == {before[kept_id]}, (
        f"configuration endpoint answered {final['cfg']['addresses']!r}, "
        f"expected only the kept node's address {before[kept_id]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
