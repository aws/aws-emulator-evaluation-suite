"""kafka-cluster-dns-name-answers-every-broker-in-vpc-and-unlisted-broker-index-rejected."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import zipfile
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kafka-cluster-dns-name-answers-every-broker-in-vpc-and-unlisted-broker-index-rejected"
GROUP = "cluster-dns"
SERVICES = ["kafka"]

# The relay forwards one query over TCP port 53 to the address in the event and returns the reply
# bytes; every assertion stays in the check.
_RELAY_SRC = '''\
import base64
import socket


def _read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(data), n))
        data += chunk
    return data


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        with socket.create_connection((event["server"], 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read_exact(sock, 2), "big")
            return {"reply": base64.b64encode(_read_exact(sock, size)).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ENI_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
                   "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses",
                   "ec2:UnassignPrivateIpAddresses"],
        "Resource": "*",
    }],
}
_TYPE_A = 1


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, budget_s=180.0):
    """Delete a log group until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2.0)


def _poll(read, ready, what, budget_s, delay_s=5.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last value {value!r}")
        time.sleep(delay_s)


def _deploy_relay(ctx, subnet_ids, group_id):
    """A relay function inside the VPC with an ENI-only inline role; returns (client, name)."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-dnsrole-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="eni", PolicyDocument=json.dumps(_ENI_POLICY))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="eni"), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-dnsfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
                VpcConfig={"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(3 * (attempt + 1))  # a new role is not yet assumable by Lambda
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return lam, fn


def _name_at(msg, pos):
    """A possibly compressed name at ``pos``: (lower-case name, next offset)."""
    labels, resume = [], None
    for _ in range(64):
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            resume = pos + 2 if resume is None else resume
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
        elif size == 0:
            return ".".join(labels).lower(), pos + 1 if resume is None else resume
        else:
            labels.append(msg[pos + 1:pos + 1 + size].decode("ascii"))
            pos += 1 + size
    raise AssertionError("a DNS name in the reply never terminates")


def _ask(ctx, lam, fn, resolver, name):
    """Send one recursive A query to ``resolver`` from inside the VPC; return the parsed reply."""
    question = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split(".")) + b"\0"
    query = (struct.pack(">HHHHHH", zlib.crc32(name.encode()) & 0xFFFF, 0x0100, 1, 0, 0, 0)
             + question + struct.pack(">HH", _TYPE_A, 1))
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": resolver,
                                "query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"relay function failed: {body!r}"
        assert "reply" in body, f"relay could not complete the query for {name}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="kafka")
    qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", reply[:12])
    assert qid == struct.unpack(">H", query[:2])[0], f"reply id {qid} is not the query's"
    pos = 12
    for _ in range(qdcount):
        pos = _name_at(reply, pos)[1] + 4
    addresses = []
    for _ in range(ancount):
        _owner, pos = _name_at(reply, pos)
        rtype, _klass, _ttl, size = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        if rtype == _TYPE_A:
            addresses.append(str(ipaddress.IPv4Address(reply[pos:pos + size])))
        pos += size
    return {"rcode": flags & 15, "addresses": sorted(addresses)}


def _create_cluster(ctx, kafka, subnet_ids, group_id):
    name = ctx.unique_name("sim2real-msk-dns-")
    arn = kafka.create_cluster_v2(
        ClusterName=name,
        Tags={"sim2real:managed": "true"},
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.t3.small",
                "ClientSubnets": subnet_ids,
                "SecurityGroups": [group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
                "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
            },
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}},
                                     "Unauthenticated": {"Enabled": False}},
            "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS"}},
        },
    )["ClusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster(kafka, arn))
    return name, arn


def _state(kafka, arn):
    try:
        return kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except kafka.exceptions.NotFoundException:
        return "GONE"


def _delete_cluster(kafka, arn):
    """Delete the cluster once it leaves CREATING and wait until it is gone."""
    _poll(lambda: _state(kafka, arn), lambda s: s != "CREATING", "cluster out of CREATING", 1500.0, 15.0)
    if _state(kafka, arn) == "GONE":
        return
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except kafka.exceptions.NotFoundException:
        return
    _poll(lambda: _state(kafka, arn), lambda s: s == "GONE", "cluster deletion", 1200.0, 15.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Inside the cluster's VPC the cluster DNS name answers the addresses of all its brokers,
    each broker name answers one of them, and a broker index the cluster does not have is refused.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/get-bootstrap-cli.html
    """
    kafka = ctx.client("kafka")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet_ids = net.subnet_ids[:2]
    resolver = str(ipaddress.IPv4Network(net.cidr).network_address + 2)
    blocks = [
        ipaddress.IPv4Network(s["CidrBlock"])
        for s in ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
    ]

    lam, fn = _deploy_relay(ctx, subnet_ids, net.security_group_id)
    _name, arn = _create_cluster(ctx, kafka, subnet_ids, net.security_group_id)
    _poll(lambda: _state(kafka, arn), lambda s: s in ("ACTIVE", "FAILED"), "cluster ACTIVE", 2400.0, 30.0)
    assert _state(kafka, arn) == "ACTIVE", f"cluster ended as {_state(kafka, arn)!r}, not ACTIVE"

    brokers = _poll(
        lambda: kafka.get_bootstrap_brokers(ClusterArn=arn).get("BootstrapBrokerStringSaslIam"),
        bool, "the SASL/IAM bootstrap string", 300.0)
    hosts = sorted(b.rpartition(":")[0] for b in brokers.split(","))
    assert len(hosts) == 2, f"bootstrap string lists {len(hosts)} brokers, expected 2"
    prefixes = sorted(h.split(".", 1)[0] for h in hosts)
    assert prefixes == ["b-1", "b-2"], f"broker host prefixes are {prefixes!r}"
    cluster_host = hosts[0].split(".", 1)[1]
    assert hosts[1].split(".", 1)[1] == cluster_host, "brokers do not share one cluster DNS name"

    whole = _poll(lambda: _ask(ctx, lam, fn, resolver, cluster_host),
                  lambda a: len(a["addresses"]) == 2, "two addresses for the cluster name", 300.0)
    assert whole["rcode"] == 0, f"cluster name query had rcode {whole['rcode']!r}"
    for addr in whole["addresses"]:
        assert any(ipaddress.IPv4Address(addr) in block for block in blocks), (
            f"address {addr!r} is outside the subnets the brokers were placed in"
        )

    singles = {}
    for host in hosts:
        answer = _ask(ctx, lam, fn, resolver, host)
        assert answer["rcode"] == 0 and len(answer["addresses"]) == 1, (
            f"broker name {host.split('.', 1)[0]!r} answered rcode {answer['rcode']!r} with "
            f"{len(answer['addresses'])} address(es), expected one"
        )
        singles[host.split(".", 1)[0]] = answer["addresses"][0]
    assert sorted(singles.values()) == whole["addresses"], (
        f"broker addresses {sorted(singles.values())!r} differ from the cluster name's "
        f"{whole['addresses']!r}"
    )

    missing = _ask(ctx, lam, fn, resolver, f"b-3.{cluster_host}")
    assert missing["rcode"] == 3 and missing["addresses"] == [], (
        f"unlisted broker b-3 answered rcode {missing['rcode']!r} with "
        f"{len(missing['addresses'])} address(es); expected NXDOMAIN with none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
