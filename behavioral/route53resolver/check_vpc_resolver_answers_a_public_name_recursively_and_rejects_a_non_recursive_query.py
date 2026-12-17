"""vpc-resolver-answers-a-public-name-recursively-and-rejects-a-non-recursive-query."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-resolver-answers-a-public-name-recursively-and-rejects-a-non-recursive-query"
GROUP = "resolver-data-plane"
SERVICES = ["route53resolver"]

_LABEL = "r53r-recursion"
_TAG_LIST = [{"Key": "sim2real", "Value": _LABEL}]

# Forwards each base64 DNS message to one server over its own TCP connection and hands back the
# raw reply bytes, or the socket error, without reading them.
_FORWARDER = r"""
import base64
import socket
import struct


def _exactly(conn, size):
    data = b""
    while len(data) < size:
        piece = conn.recv(size - len(data))
        if not piece:
            raise OSError(f"connection closed after {len(data)} of {size} bytes")
        data += piece
    return data


def handler(event, context):
    results = []
    for encoded in event["messages"]:
        message = base64.b64decode(encoded)
        try:
            with socket.create_connection((event["server"], 53), timeout=5) as conn:
                conn.sendall(struct.pack("!H", len(message)) + message)
                (length,) = struct.unpack("!H", _exactly(conn, 2))
                results.append({"reply": base64.b64encode(_exactly(conn, length)).decode()})
        except OSError as exc:
            results.append({"error": repr(exc)})
    return results
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# The function needs only its VPC network interface; without Logs permissions it writes no logs.
_INTERFACE_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
                              "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses",
                              "ec2:UnassignPrivateIpAddresses"],
                   "Resource": "*"}],
}

_QTYPE_A = 1
_QTYPE_CNAME = 5
_FLAG_QR, _FLAG_AA, _FLAG_TC, _FLAG_RD, _FLAG_RA = 0x8000, 0x0400, 0x0200, 0x0100, 0x0080
_RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _wait_s(ctx, wanted: float) -> float:
    """``wanted`` seconds, cut to what the check's budget still leaves."""
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, left - 30.0))


def _until(ctx, read, ok, *, wait_s: float, what: str):
    """Repeat ``read()`` until ``ok`` accepts it, raising with the last value when time runs out."""
    deadline = time.monotonic() + _wait_s(ctx, wait_s)
    while True:
        value = read()
        if ok(value):
            return value
        assert time.monotonic() < deadline, f"{what}; last read {value!r}"
        time.sleep(2)


# ---- DNS wire format ---------------------------------------------------------------------------

def _encode_query(name: str, qid: int, *, recursion: bool) -> bytes:
    flags = _FLAG_RD if recursion else 0
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(
        "!HH", _QTYPE_A, 1)


def _read_name(buf: bytes, pos: int):
    """The dotted name at ``pos`` (following compression pointers) and the offset after it."""
    labels, after, hops = [], None, 0
    while True:
        size = buf[pos]
        if size & 0xC0 == 0xC0:
            hops += 1
            assert hops < 64, "a compression pointer loop in the reply"
            if after is None:
                after = pos + 2
            pos = ((size & 0x3F) << 8) | buf[pos + 1]
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if after is None else after)
        labels.append(buf[pos + 1:pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _decode_reply(buf: bytes) -> dict:
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    pos, question = 12, []
    for _ in range(qd):
        name, pos = _read_name(buf, pos)
        qtype, _qclass = struct.unpack("!HH", buf[pos:pos + 4])
        question.append((name, qtype))
        pos += 4
    answers = []
    for _ in range(an):
        owner, pos = _read_name(buf, pos)
        rtype, _rclass, ttl, size = struct.unpack("!HHIH", buf[pos:pos + 10])
        pos += 10
        if rtype == _QTYPE_A:
            value = str(ipaddress.IPv4Address(buf[pos:pos + 4]))
        elif rtype == _QTYPE_CNAME:
            value = _read_name(buf, pos)[0]
        else:
            value = buf[pos:pos + size].hex()
        answers.append({"owner": owner, "type": rtype, "ttl": ttl, "value": value})
        pos += size
    return {"id": qid, "qr": bool(flags & _FLAG_QR), "aa": bool(flags & _FLAG_AA),
            "tc": bool(flags & _FLAG_TC), "rd": bool(flags & _FLAG_RD),
            "ra": bool(flags & _FLAG_RA), "rcode": _RCODE.get(flags & 0xF, str(flags & 0xF)),
            "question": question, "answers": answers, "authority": ns, "additional": ar}


def _addresses_of(reply: dict, name: str) -> list:
    """The A addresses ``name`` resolves to, following the CNAME chain in the answer section."""
    target, seen = name.lower(), set()
    while target not in seen:
        seen.add(target)
        alias = [r["value"] for r in reply["answers"]
                 if r["owner"] == target and r["type"] == _QTYPE_CNAME]
        if not alias:
            break
        target = alias[0]
    return sorted(r["value"] for r in reply["answers"]
                  if r["owner"] == target and r["type"] == _QTYPE_A)


# ---- the vantage: a function inside the VPC ----------------------------------------------------

def _zipped(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("index.py", source)
    return out.getvalue()


def _remove_role(iam, role: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if _err(exc) != "NoSuchEntity":
            raise


def _remove_group(ec2, group_id: str) -> None:
    """Delete the security group, backing off while a released interface still holds it."""
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            if _err(exc) == "InvalidGroup.NotFound":
                return
            if _err(exc) != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


def _remove_function(lam, name: str) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if _err(exc) != "ResourceNotFoundException":
            raise


def _remove_url(lam, name: str) -> None:
    try:
        lam.delete_function_url_config(FunctionName=name)
    except ClientError as exc:
        if _err(exc) != "ResourceNotFoundException":
            raise


def _group_interfaces(ec2, group_id: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}])
    return [eni["NetworkInterfaceId"] for page in pages for eni in page["NetworkInterfaces"]]


def _release(ctx, lam, ec2, name: str, group_id: str) -> None:
    """Delete the function and wait for Lambda to drop its interface, which outlasts teardown."""
    _remove_url(lam, name)
    _remove_function(lam, name)
    _until(ctx, lambda: _group_interfaces(ec2, group_id), lambda held: not held, wait_s=1200,
           what="Lambda kept the function's network interface after the delete")


def _create_vantage(ctx, lam, ec2, iam, net, resolver: str):
    """A function in the VPC whose only egress is TCP 53 to the VPC Resolver."""
    role = ctx.unique_name("sim2real-r53r-rec-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=_TAG_LIST)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="vpc-interface-only",
                        PolicyDocument=json.dumps(_INTERFACE_ONLY))

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-r53r-rec-"), VpcId=net.vpc_id,
        Description="sim2real resolver vantage, TCP 53 to the VPC resolver only",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG_LIST}])["GroupId"]
    ctx.on_cleanup(lambda: _remove_group(ec2, group_id))
    ec2.revoke_security_group_egress(GroupId=group_id, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 53, "ToPort": 53,
         "IpRanges": [{"CidrIp": f"{resolver}/32"}]}])

    name = ctx.unique_name("sim2real-r53r-rec-")
    # Lambda refuses a just-created role until IAM has propagated it; nothing reports when.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zipped(_FORWARDER)},
                Timeout=30, MemorySize=128, Tags={"sim2real": _LABEL},
                VpcConfig={"SubnetIds": net.subnet_ids[:1], "SecurityGroupIds": [group_id]})
            break
        except ClientError as exc:
            if _err(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(lambda: _remove_function(lam, name))
    state = _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
                   lambda s: s != "Pending", wait_s=600,
                   what="the function stayed Pending")
    assert state == "Active", f"the function settled in state {state!r}, expected 'Active'"
    return name, group_id


def _claim(ctx, lam, name: str, resolver: str) -> None:
    url = lam.create_function_url_config(FunctionName=name, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(lambda: _remove_url(lam, name))
    host = urllib.parse.urlsplit(url).hostname
    assert host, f"the function URL {url!r} carries no host name"

    qids = iter(range(0x2000, 0x3000))

    def ask(recursion: bool) -> dict:
        qid = next(qids)
        query = _encode_query(host, qid, recursion=recursion)
        raw = None
        try:
            resp = lam.invoke(FunctionName=name, Payload=json.dumps(
                {"server": resolver, "messages": [base64.b64encode(query).decode()]}).encode())
            out = json.loads(resp["Payload"].read())
            assert "FunctionError" not in resp, f"the forwarding function failed: {out!r}"
            if "reply" in out[0]:
                raw = base64.b64decode(out[0]["reply"])
        finally:
            ctx.dns_exchange(query, raw, vantage="vpc", service="lambda")
        assert raw is not None, f"the VPC Resolver sent no reply: {out[0].get('error')!r}"
        reply = _decode_reply(raw)
        assert reply["id"] == qid and reply["qr"], (
            f"the reply is not a response to query {qid}: id {reply['id']}, QR {reply['qr']}")
        return reply

    # The control: with recursion desired, the Resolver walks public DNS for the URL's name.
    recursive = _until(ctx, lambda: ask(True),
                       lambda r: r["rcode"] == "NOERROR" and _addresses_of(r, host),
                       wait_s=120, what="the function URL name never resolved recursively")
    assert recursive["ra"] and recursive["rd"], (
        f"the answer has RA={recursive['ra']} RD={recursive['rd']}, expected both set")
    assert not recursive["aa"], "the VPC Resolver marked its recursive answer authoritative"
    assert recursive["question"] == [(host, _QTYPE_A)], (
        f"the answer echoes question {recursive['question']!r}, expected the A query it was sent")
    addresses = _addresses_of(recursive, host)
    assert all(ipaddress.ip_address(a).is_global for a in addresses), (
        f"the public name resolved to non-public addresses {addresses!r}")

    # The same question without recursion desired: the Resolver serves only recursive queries.
    plain = ask(False)
    assert (plain["rcode"], plain["answers"], plain["authority"]) == ("REFUSED", [], 0), (
        f"a non-recursive query answered {plain!r}, expected REFUSED with no answer or authority")

    # The refusal is about the RD bit alone: the same vantage still gets a recursive answer.
    again = ask(True)
    assert again["rcode"] == "NOERROR" and _addresses_of(again, host), (
        f"after the refusal a recursive query answered {again!r}, expected public addresses")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The VPC Resolver answers a recursive A query for a public name with an unauthoritative
    answer of public addresses, and refuses the same query sent without recursion desired.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver.html
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html
    """
    lam, ec2, iam = ctx.client("lambda"), ctx.client("ec2"), ctx.client("iam")
    net = ctx.network()
    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)
    name, group_id = _create_vantage(ctx, lam, ec2, iam, net, resolver)
    try:
        _claim(ctx, lam, name, resolver)
    finally:
        _release(ctx, lam, ec2, name, group_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
