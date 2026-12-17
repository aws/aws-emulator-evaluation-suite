"""alb-name-answer-moves-out-of-a-disabled-zone-and-single-subnet-set-subnets-rejected."""
from __future__ import annotations

import base64
import io
import itertools
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-name-answer-moves-out-of-a-disabled-zone-and-single-subnet-set-subnets-rejected"
GROUP = "load-balancer-dns"
SERVICES = ["elbv2"]

_LABEL = [{"Key": "sim2real", "Value": "elbv2-zone-answers"}]

# Sends the base64 DNS message it is given to the function's own resolver over TCP and returns the
# reply bytes, or the error text; it never reads the answer.
_RELAY_SOURCE = r'''
import base64
import socket


def _nameserver():
    with open("/etc/resolv.conf") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def _read(sock, size):
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("closed after %d of %d bytes" % (len(buf), size))
        buf += chunk
    return buf


def handler(event, context):
    server = _nameserver()
    if server is None:
        return {"reply": None, "error": "no nameserver configured"}
    message = base64.b64decode(event["message"])
    try:
        with socket.create_connection((server, 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(struct_len(message) + message)
            size = int.from_bytes(_read(sock, 2), "big")
            return {"reply": base64.b64encode(_read(sock, size)).decode(), "error": None}
    except Exception as exc:
        return {"reply": None, "error": "%s: %s" % (type(exc).__name__, exc)}


def struct_len(message):
    return len(message).to_bytes(2, "big")
'''

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("relay.py", source)
    return buf.getvalue()


def _make_relay(ctx) -> str:
    """A function outside any VPC whose role carries only its trust policy."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-zonedns-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-zonedns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="relay.handler", Code={"ZipFile": _zip(_RELAY_SOURCE)},
                                Timeout=15, MemorySize=128, Tags={"sim2real": "elbv2-zone-answers"})
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn


def _a_query(name: str, ident: int) -> bytes:
    """A recursive A/IN question for ``name``."""
    head = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return head + labels + b"\x00" + struct.pack(">HH", 1, 1)


def _name_at(msg: bytes, pos: int) -> tuple[str, int]:
    """The domain name at ``pos`` and the offset after it, following compression pointers."""
    parts: list[str] = []
    end = None
    for _ in range(128):
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            continue
        if size == 0:
            return ".".join(parts) + ".", (end if end is not None else pos + 1)
        parts.append(msg[pos + 1:pos + 1 + size].decode("ascii").lower())
        pos += 1 + size
    raise AssertionError("a DNS name in the reply loops through compression pointers")


def _parse(msg: bytes) -> dict:
    ident, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _name_at(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        owner, pos = _name_at(msg, pos)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        data = msg[pos:pos + size]
        pos += size
        value = ".".join(str(b) for b in data) if rtype == 1 and size == 4 else data.hex()
        answers.append({"name": owner, "type": rtype, "ttl": ttl, "value": value})
    return {"id": ident, "rcode": flags & 0x000F, "answers": answers}


def _ask(ctx, fn: str, name: str, ident: int) -> dict:
    """One A question for ``name`` through the relay function, logged as a DNS exchange."""
    query = _a_query(name.rstrip("."), ident)
    reply = None
    try:
        out = json.loads(ctx.client("lambda").invoke(
            FunctionName=fn,
            Payload=json.dumps({"message": base64.b64encode(query).decode()}),
        )["Payload"].read())
        assert out.get("reply"), f"the relay read no DNS reply for {name!r}: {out!r}"
        reply = base64.b64decode(out["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="elbv2")
    parsed = _parse(reply)
    assert parsed["id"] == ident, f"the reply answers query id {parsed['id']} instead of {ident}"
    return parsed


def _interface_zones(ec2, addresses: list[str]) -> dict:
    """Public address -> (availability zone, interface description) for addresses held by an ENI."""
    if not addresses:
        return {}
    found = ec2.describe_network_interfaces(
        Filters=[{"Name": "association.public-ip", "Values": addresses}])["NetworkInterfaces"]
    return {n["Association"]["PublicIp"]: (n["AvailabilityZone"], n.get("Description", ""))
            for n in found}


def _node_interfaces(ec2, marker: str) -> list[tuple[str, bool]]:
    """(zone, holds a public address) for each interface of the load balancer."""
    found = ec2.describe_network_interfaces(
        Filters=[{"Name": "description", "Values": [marker]}])["NetworkInterfaces"]
    return sorted((n["AvailabilityZone"], "Association" in n) for n in found)


def _answer_within(resolver, ec2, name: str, marker: str, allowed: list[str],
                   budget_s: float = 420.0) -> list[str]:
    """Poll until the name answers only node addresses of this load balancer in ``allowed`` zones.

    Returns the zone of each answered address.
    """
    deadline = time.monotonic() + budget_s
    pause = 2.0
    seen: list[list[str]] = []
    while True:
        reply = resolver(name)
        records = reply["answers"]
        addresses = sorted(a["value"] for a in records if a["type"] == 1)
        held = _interface_zones(ec2, addresses)
        zones = sorted(held[a][0] for a in addresses if a in held)
        if (reply["rcode"] == 0 and addresses and len(held) == len(addresses)
                and all(d == marker for _, d in held.values()) and set(zones) <= set(allowed)
                and all(a["type"] == 1 and a["name"] == name for a in records)):
            return zones
        if zones not in seen:
            seen.append(zones)
        assert time.monotonic() < deadline, (
            f"within {budget_s}s the load balancer name never answered only its own node addresses "
            f"in zones {sorted(allowed)!r}; last rcode {reply['rcode']}, {len(addresses)} "
            f"address(es), {len(addresses) - len(held)} held by no interface, "
            f"{sum(1 for _, d in held.values() if d != marker)} by another owner's; answered zone "
            f"sets {seen!r}; node interfaces (zone, public) {_node_interfaces(ec2, marker)!r}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _enabled_zones(elbv2, lb_arn: str) -> list[str]:
    lb = elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
    return sorted(z["ZoneName"] for z in lb["AvailabilityZones"])


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; an accepted call fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("SetSubnets with a single subnet was accepted")


def _remove_load_balancer(elbv2, ec2, lb_arn: str, budget_s: float = 600.0) -> None:
    """Delete the load balancer and wait until AWS has released its node interfaces."""
    marker = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while ec2.describe_network_interfaces(
            Filters=[{"Name": "description", "Values": [marker]}])["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"node interfaces of the deleted load balancer remain after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _remove_group(ec2, group_id: str) -> None:
    """Delete the security group once no interface holds it."""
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
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An ALB's DNS name answers only its own node addresses in enabled zones, and disabling the zone
    that holds them moves the answer into the zones still enabled; single-subnet SetSubnets is refused.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-subnets.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    net = ctx.network()
    zones = list(net.availability_zones)[:3]
    assert len(zones) == 3, f"three availability zones are needed; the network offers {zones!r}"
    enabled = sorted(zones[:2])
    spare = zones[2]

    fn = _make_relay(ctx)
    idents = itertools.count(0x2A01)

    def resolver(name: str) -> dict:
        return _ask(ctx, fn, name, next(idents) & 0xFFFF)

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-zonedns-sg-"), Description="sim2real no ingress",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove_group(ec2, group_id))

    lb = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-zd-"), Type="application", Scheme="internet-facing",
        Subnets=[net.subnets[z] for z in enabled], SecurityGroups=[group_id], Tags=_LABEL,
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _remove_load_balancer(elbv2, ec2, lb_arn))
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    name = lb["DNSName"].lower().rstrip(".") + "."
    marker = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]

    answered = _answer_within(resolver, ec2, name, marker, enabled)

    # A single subnet is refused: the enabled zones stay as they were.
    code, message = _refusal(lambda: elbv2.set_subnets(
        LoadBalancerArn=lb_arn, Subnets=[net.subnets[enabled[0]]]))
    assert (code, message) == (
        "ValidationError", "At least two subnets in two different Availability Zones must be specified"
    ), f"single-subnet SetSubnets answered {(code, message)!r}"
    assert _enabled_zones(elbv2, lb_arn) == enabled, (
        f"the refused SetSubnets changed the enabled zones to {_enabled_zones(elbv2, lb_arn)!r}"
    )
    # A read after the refusal still answers only own node addresses in the enabled zones.
    _answer_within(resolver, ec2, name, marker, enabled, budget_s=0.0)

    # The legal neighbour, two subnets that leave out the answered node's zone, is accepted.
    dropped = answered[0]
    kept = sorted([z for z in enabled if z != dropped] + [spare])
    shrunk = elbv2.set_subnets(LoadBalancerArn=lb_arn, Subnets=[net.subnets[z] for z in kept])
    reported = sorted(z["ZoneName"] for z in shrunk["AvailabilityZones"])
    assert reported == kept, f"two-subnet SetSubnets reported zones {reported!r}, not {kept!r}"
    assert _enabled_zones(elbv2, lb_arn) == kept, (
        f"the load balancer lists zones {_enabled_zones(elbv2, lb_arn)!r}, not {kept!r}"
    )
    moved = _answer_within(resolver, ec2, name, marker, kept)
    assert dropped not in moved, (
        f"the disabled zone {dropped!r} still answers a node address: zones {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
