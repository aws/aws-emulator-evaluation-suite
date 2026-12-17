"""classic-load-balancer-alias-evaluating-target-health-fails-over-until-an-instance-is-in-service."""

from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-load-balancer-alias-evaluating-target-health-fails-over-until-an-instance-is-in-service"
GROUP = "alias-health"
SERVICES = ["elb", "route53"]

_TAG = {"Key": "sim2real", "Value": "clb-alias-target-health"}
_FALLBACK_IP = "192.0.2.44"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

# The relay sends one DNS message over TCP 53 to the server it is handed and returns the reply.
_RELAY_SRC = '''
import base64, socket, struct

def handler(event, context):
    try:
        host = socket.gethostbyname(event["server"])
        msg = base64.b64decode(event["query"])
        with socket.create_connection((host, 53), timeout=5) as s:
            s.sendall(struct.pack("!H", len(msg)) + msg)
            buf = b""
            while len(buf) < 2:
                part = s.recv(2 - len(buf))
                if not part:
                    return {"error": "closed before length"}
                buf += part
            size = struct.unpack("!H", buf)[0]
            body = b""
            while len(body) < size:
                part = s.recv(size - len(body))
                if not part:
                    return {"error": "closed mid-reply"}
                body += part
        return {"reply": base64.b64encode(body).decode()}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, *, budget_s, what, every_s=2.0):
    """Poll ``read()`` until ``ok`` holds; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last={last!r}")
        time.sleep(every_s)


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 120.0))


def _reap_log_group(logs, name, *, reads=3, budget_s=60.0):
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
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
            time.sleep(2)


# ---- DNS message encoding --------------------------------------------------------------------


def _question(name, qtype=1):
    qid = secrets.randbits(16)
    head = struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 0)  # RD off: the zone's own server answers
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return qid, head + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def _skip_name(buf, off):
    while True:
        n = buf[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def _answer(reply, qid):
    """``(rcode, aa, sorted A addresses in the answer section)`` of a reply to query ``qid``."""
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", reply[:12])
    assert rid == qid, f"reply id {rid} does not match query id {qid}"
    off = 12
    for _ in range(qd):
        off = _skip_name(reply, off) + 4
    addresses = []
    for _ in range(an):
        off = _skip_name(reply, off)
        rtype, _cls, _ttl, size = struct.unpack("!HHIH", reply[off:off + 10])
        off += 10
        if rtype == 1 and size == 4:
            addresses.append(str(ipaddress.IPv4Address(reply[off:off + 4])))
        off += size
    return flags & 0xF, bool(flags & 0x0400), sorted(addresses)


# ---- the relay function ----------------------------------------------------------------------


def _relay(ctx):
    """A function outside any VPC whose role carries only its trust policy; returns its invoker."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-dnsrelay-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-xsvc-dnsrelay-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("relay.py", _RELAY_SRC)
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=arn,
                                Handler="relay.handler", Code={"ZipFile": buf.getvalue()},
                                Timeout=15, Tags={_TAG["Key"]: _TAG["Value"]})
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def ask(server, name):
        qid, query = _question(name)
        reply = None
        try:
            out = lam.invoke(FunctionName=fn, Payload=json.dumps(
                {"server": server, "query": base64.b64encode(query).decode()}).encode())
            body = json.loads(out["Payload"].read())
            assert "reply" in body, f"the relay got no DNS reply from {server}: {body!r}"
            reply = base64.b64decode(body["reply"])
        finally:
            ctx.dns_exchange(query, reply, vantage="function", service="route53")
        return _answer(reply, qid)

    return ask


# ---- hosted zone -----------------------------------------------------------------------------


def _delete_zone(r53, zone_id):
    try:
        pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        extra = [r for p in pages for r in p["ResourceRecordSets"] if r["Type"] not in ("NS", "SOA")]
        if extra:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
                {"Action": "DELETE", "ResourceRecordSet": r} for r in extra]})
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _insync(r53, change_id, budget_s):
    _until(lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
           lambda s: s == "INSYNC", budget_s=budget_s, what=f"change {change_id} to be INSYNC")


# ---- network, load balancer, instance --------------------------------------------------------


def _group(ctx, ec2, vpc_id, label):
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-xsvc-{label}-"), Description="sim2real check group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [_TAG]}])["GroupId"]

    def delete():
        # An instance's interface leaves the group only once the instance is terminated.
        for attempt in range(10):
            try:
                ec2.delete_security_group(GroupId=gid)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 15))

    ctx.on_cleanup(delete)
    return gid


def _lb_interface_ips(ec2, lb_name):
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "description", "Values": [f"ELB {lb_name}"]}])
    return sorted(i["PrivateIpAddress"] for p in pages for i in p["NetworkInterfaces"])


def _terminate(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(InstanceIds=[instance_id],
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _delete_lb(elb, ec2, name):
    elb.delete_load_balancer(LoadBalancerName=name)  # idempotent: a missing name succeeds
    _until(lambda: _lb_interface_ips(ec2, name), lambda ips: not ips, budget_s=300,
           what=f"the interfaces of load balancer {name} to be released")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A failover PRIMARY alias to a Classic Load Balancer with EvaluateTargetHealth answers the
    SECONDARY while no registered instance is healthy and the balancer's addresses once one is
    InService; a simple alias to it without EvaluateTargetHealth answers the balancer throughout.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_AliasTarget.html
    """
    r53 = ctx.client("route53")
    elb = ctx.client("elb")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()
    ask = _relay(ctx)

    zone_name = f"{ctx.unique_name('sim2real-clb-')}.example.test"
    zone = r53.create_hosted_zone(Name=zone_name, CallerReference=secrets.token_hex(16),
                                  HostedZoneConfig={"Comment": "sim2real check zone"})
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(lambda: _delete_zone(r53, zone_id))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"unexpected zone id shape {zone_id!r}"
    server = sorted(zone["DelegationSet"]["NameServers"])[0]

    # The balancer takes the VPC's default group; the instance admits only that group on 22.
    inst_sg = _group(ctx, ec2, net.vpc_id, "clbinst")
    ec2.authorize_security_group_ingress(GroupId=inst_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "UserIdGroupPairs": [{"GroupId": net.security_group_id}]}])

    lb_name = ctx.unique_name("sim2real-clb-")
    subnets = net.subnet_ids[:2]
    elb.create_load_balancer(
        LoadBalancerName=lb_name, Scheme="internal", Subnets=subnets,
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstanceProtocol": "TCP",
                    "InstancePort": 22}],
        Tags=[_TAG])
    ctx.on_cleanup(lambda: _delete_lb(elb, ec2, lb_name), holds_earlier=True)
    elb.configure_health_check(LoadBalancerName=lb_name, HealthCheck={
        "Target": "TCP:22", "Interval": 5, "Timeout": 2,
        "UnhealthyThreshold": 2, "HealthyThreshold": 2})
    desc = elb.describe_load_balancers(LoadBalancerNames=[lb_name])["LoadBalancerDescriptions"][0]

    evaluated, ignored = f"evaluated.{zone_name}", f"ignored.{zone_name}"
    target = {"HostedZoneId": desc["CanonicalHostedZoneNameID"], "DNSName": desc["DNSName"]}
    changes = [
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": evaluated, "Type": "A", "SetIdentifier": "primary", "Failover": "PRIMARY",
            "AliasTarget": {**target, "EvaluateTargetHealth": True}}},
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": evaluated, "Type": "A", "SetIdentifier": "secondary", "Failover": "SECONDARY",
            "TTL": 1, "ResourceRecords": [{"Value": _FALLBACK_IP}]}},
        # The control: a simple alias to the same balancer that does not evaluate its health.
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": ignored, "Type": "A",
            "AliasTarget": {**target, "EvaluateTargetHealth": False}}},
    ]
    change = r53.change_resource_record_sets(HostedZoneId=zone_id,
                                             ChangeBatch={"Changes": changes})
    change_id = change["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/C[A-Z0-9]+", change_id), f"unexpected change id shape {change_id!r}"
    _insync(r53, change_id, _budget(ctx, 300))

    vpc_cidr = ipaddress.ip_network(net.cidr)

    def served(name):
        """The zone's answer for ``name`` beside the balancer's interface addresses read now."""
        return ask(server, name), _lb_interface_ips(ec2, lb_name)

    def balancer_answer(pair):
        (rcode, aa, got), ips = pair
        # The balancer's name answers the nodes it routes through, each one of its interfaces.
        return (rcode, aa) == (0, True) and bool(got) and set(got) <= set(ips)

    # The non-evaluating alias answers the balancer's own interface addresses.
    (_, _, got), _ = _until(lambda: served(ignored), balancer_answer, budget_s=_budget(ctx, 300),
                            every_s=5, what=f"{ignored} to answer the balancer interface addresses")
    assert all(ipaddress.ip_address(ip) in vpc_cidr for ip in got), (
        f"an internal balancer's addresses sit in the VPC {vpc_cidr}: {got!r}")

    # No instance registered: the evaluating alias is unhealthy and the SECONDARY is served.
    rcode, aa, got = _until(lambda: ask(server, evaluated), lambda a: a[2] == [_FALLBACK_IP],
                            budget_s=_budget(ctx, 300), every_s=5,
                            what=f"{evaluated} to answer the secondary {_FALLBACK_IP}")
    assert (rcode, aa) == (0, True), f"expected an authoritative NOERROR, got {(rcode, aa)!r}"

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnets[0], "Groups": [inst_sg],
                            "AssociatePublicIpAddress": False}],
        TagSpecifications=[{"ResourceType": t, "Tags": [_TAG]} for t in ("instance", "volume")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id), holds_earlier=True)
    assert re.fullmatch(r"i-[0-9a-f]+", instance_id), f"unexpected instance id shape {instance_id!r}"
    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    elb.register_instances_with_load_balancer(LoadBalancerName=lb_name,
                                              Instances=[{"InstanceId": instance_id}])
    states = _until(
        lambda: elb.describe_instance_health(LoadBalancerName=lb_name)["InstanceStates"],
        lambda s: [x["State"] for x in s] == ["InService"], budget_s=_budget(ctx, 420),
        what=f"instance {instance_id} to be InService behind {lb_name}")
    assert [x["InstanceId"] for x in states] == [instance_id], f"unexpected states {states!r}"

    # One InService instance: the evaluating alias is healthy and answers the balancer.
    (_, _, got), _ = _until(lambda: served(evaluated), balancer_answer,
                            budget_s=_budget(ctx, 420), every_s=5,
                            what=f"{evaluated} to answer the balancer interface addresses")
    assert _FALLBACK_IP not in got, f"the healthy primary must not mix in the secondary: {got!r}"
    pair = served(ignored)
    assert balancer_answer(pair), f"the non-evaluating alias must keep answering the balancer: {pair!r}"

    # The slow deletes run in-band so the cleanup budget only has to delete the cheap pieces.
    _terminate(ec2, instance_id)
    _delete_lb(elb, ec2, lb_name)
    pages = elb.get_paginator("describe_load_balancers").paginate()
    names = [d["LoadBalancerName"] for p in pages for d in p["LoadBalancerDescriptions"]]
    assert lb_name not in names, f"{lb_name} is still listed after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
