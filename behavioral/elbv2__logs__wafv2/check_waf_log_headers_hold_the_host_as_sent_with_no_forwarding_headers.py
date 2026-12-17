"""waf-log-headers-hold-the-host-as-sent-with-no-forwarding-headers."""
from __future__ import annotations

import json
import re
import socket
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "waf-log-headers-hold-the-host-as-sent-with-no-forwarding-headers"
GROUP = "waf-logging"
SERVICES = ["elbv2", "logs", "wafv2"]

_TAG = {"Key": "sim2real", "Value": "waf-host-log"}
# A reserved test name, not the load balancer's own: the default listener rule answers it too.
_OTHER_HOST = "client.example.test"


def _left(ctx, cap_s: float) -> float:
    """``cap_s`` bounded by the runner's remaining time, never below a short floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _poll(ctx, read, ok, *, timeout_s: float, what: str):
    """Repeat ``read`` until ``ok`` holds for its result; raise with the last result otherwise."""
    end = time.monotonic() + _left(ctx, timeout_s)
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still unmet; last read {last!r}")
        time.sleep(2)


def _err(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _retry(call, transient: frozenset, *, tries: int = 8):
    """Retry ``call`` on the given transient codes only, backing off exponentially."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if _err(exc) not in transient or n == tries - 1:
                raise
            time.sleep(min(2 ** n, 30))
    raise AssertionError("unreachable")


def _send(ctx, published_host: str, request_lines: list[str]):
    """Write the request lines verbatim to port 80 of the load balancer; ``(status, body)``."""
    wire = ("\r\n".join(request_lines) + "\r\n\r\n").encode("ascii")
    try:
        with socket.create_connection(ctx.endpoint_host(published_host, 80), timeout=15) as conn:
            conn.sendall(wire)
            data = b""
            while chunk := conn.recv(65536):
                data += chunk
    except OSError as exc:
        return None, repr(exc)
    head, _, body = data.partition(b"\r\n\r\n")
    parts = head.split(b"\r\n", 1)[0].split(b" ")
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    return status, body.decode("utf-8", "replace")


def _logged(logs, group: str, needle: str, since_ms: int) -> list[dict]:
    """The records in ``group`` whose text contains ``needle``, every page read."""
    out: list[dict] = []
    kw = {"logGroupName": group, "startTime": since_ms, "filterPattern": f'"{needle}"'}
    while True:
        try:
            page = logs.filter_log_events(**kw)
        except ClientError as exc:
            if _err(exc) == "ResourceNotFoundException":
                return out
            raise
        out.extend(json.loads(ev["message"]) for ev in page.get("events", []))
        if not page.get("nextToken"):
            return out
        kw["nextToken"] = page["nextToken"]


def _gone_on(call, *missing: str):
    def teardown() -> None:
        try:
            call()
        except ClientError as exc:
            if _err(exc) not in missing:
                raise

    return teardown


def _remove_acl(waf, name: str, acl_id: str):
    def teardown() -> None:
        for n in range(8):
            try:
                lock = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
                waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=lock)
                return
            except ClientError as exc:
                if _err(exc) == "WAFNonexistentItemException":
                    return
                # Disassociation settles shortly after it returns.
                if _err(exc) not in ("WAFAssociatedItemException", "WAFOptimisticLockException",
                                     "WAFUnavailableEntityException") or n == 7:
                    raise
                time.sleep(min(2 ** n, 30))

    return teardown


def _remove_lb(ctx, elb, ec2, arn: str, sg_id: str):
    def teardown() -> None:
        try:
            elb.delete_load_balancer(LoadBalancerArn=arn)
        except ClientError as exc:
            if _err(exc) != "LoadBalancerNotFound":
                raise

        def absent():
            try:
                elb.describe_load_balancers(LoadBalancerArns=[arn])
            except ClientError as exc:
                if _err(exc) == "LoadBalancerNotFound":
                    return True
                raise
            return False

        _poll(ctx, absent, bool, timeout_s=300, what="load balancer deleted")
        # Its network interfaces hold the security group until they are released.
        _poll(ctx, lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [sg_id]}])["NetworkInterfaces"],
            lambda found: found == [], timeout_s=600, what="load balancer interfaces released")

    return teardown


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A web ACL on an ALB logs each request's headers as the client sent them: the Host it chose
    (the ALB's own name or another), and no X-Forwarded-* or other header the client never sent.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html
    """
    waf = ctx.client("wafv2")
    logs = ctx.client("logs")
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("h")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"an ALB needs two zones; the network offers {net.subnets!r}"

    group = ctx.unique_name("aws-waf-logs-sim2real-xsvc-")
    logs.create_log_group(logGroupName=group, tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_gone_on(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    arn_of_group = next(g["arn"] for g in logs.describe_log_groups(
        logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group).removesuffix(":*")

    acl_name = ctx.unique_name("sim2real-xsvc-acl-")
    probe_rule = f"probe-{tag}"
    off = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    # The one rule blocks a probe path, so enforcement is observable before the graded requests.
    acl = waf.create_web_acl(
        Name=acl_name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Tags=[_TAG],
        VisibilityConfig=dict(off, MetricName=acl_name.replace("-", "")),
        Rules=[{
            "Name": probe_rule, "Priority": 0, "Action": {"Block": {}},
            "VisibilityConfig": dict(off, MetricName=probe_rule.replace("-", "")),
            "Statement": {"ByteMatchStatement": {
                "SearchString": f"/{tag}/probe".encode(), "PositionalConstraint": "STARTS_WITH",
                "FieldToMatch": {"UriPath": {}},
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
        }],
    )["Summary"]
    ctx.on_cleanup(_remove_acl(waf, acl_name, acl["Id"]))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:wafv2:{ctx.region}:\d{{12}}:regional/webacl/{acl_name}/[0-9a-f-]{{36}}",
        acl["ARN"]), f"web ACL ARN {acl['ARN']!r} has an unexpected form"

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), VpcId=net.vpc_id,
        Description="sim2real waf header logging listener",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [_TAG]}])["GroupId"]

    def _drop_sg() -> None:
        try:
            _retry(lambda: ec2.delete_security_group(GroupId=sg_id),
                   frozenset({"DependencyViolation"}))
        except ClientError as exc:
            if _err(exc) != "InvalidGroup.NotFound":
                raise

    ctx.on_cleanup(_drop_sg)
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"security group id {sg_id!r}"
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()]}])

    created = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-"), Subnets=subnets, SecurityGroups=[sg_id],
        Scheme="internet-facing", Type="application", IpAddressType="ipv4",
        Tags=[_TAG])["LoadBalancers"][0]
    lb_arn = created["LoadBalancerArn"]
    ctx.on_cleanup(_remove_lb(ctx, elb, ec2, lb_arn, sg_id))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:loadbalancer/app/[^/]+/"
        r"[0-9a-f]{16}", lb_arn), f"load balancer ARN {lb_arn!r} has an unexpected form"
    lb = _poll(ctx, lambda: elb.describe_load_balancers(
        LoadBalancerArns=[lb_arn])["LoadBalancers"][0],
        lambda d: d["State"]["Code"] != "provisioning", timeout_s=600,
        what="load balancer leaving provisioning")
    assert lb["State"]["Code"] == "active", f"load balancer state {lb['State']!r}"
    dns = lb["DNSName"]

    reply = f"served {tag}"
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": reply}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_gone_on(lambda: elb.delete_listener(ListenerArn=listener), "ListenerNotFound"))

    waf.put_logging_configuration(LoggingConfiguration={
        "ResourceArn": acl["ARN"], "LogDestinationConfigs": [arn_of_group]})
    ctx.on_cleanup(_gone_on(lambda: waf.delete_logging_configuration(ResourceArn=acl["ARN"]),
                            "WAFNonexistentItemException"))
    _retry(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=lb_arn),
           frozenset({"WAFUnavailableEntityException"}))
    ctx.on_cleanup(_gone_on(lambda: waf.disassociate_web_acl(ResourceArn=lb_arn),
                            "WAFNonexistentItemException"))

    def _lines(path: str, host: str) -> list[str]:
        return [f"GET {path} HTTP/1.1", f"Host: {host}", f"User-Agent: hdr-check/{tag}",
                "Accept: text/plain", "Connection: close"]

    streak = {"run": 0, "i": 0}

    def _enforcing():
        streak["i"] += 1
        probe = _send(ctx, dns, _lines(f"/{tag}/probe-{streak['i']}", dns))
        plain = _send(ctx, dns, _lines(f"/{tag}/warm-{streak['i']}", dns))
        hit = probe[0] == 403 and plain == (200, reply)
        streak["run"] = streak["run"] + 1 if hit else 0
        return streak["run"], probe, plain

    # Three agreeing rounds in a row: every node of the load balancer enforces the web ACL.
    _poll(ctx, _enforcing, lambda r: r[0] >= 3, timeout_s=600,
          what="the web ACL enforced on the load balancer")

    since_ms = int(time.time() * 1000) - 120_000
    sent = {f"/{tag}/own-name": dns, f"/{tag}/other-name": _OTHER_HOST}
    sent_lines = {}
    for path, host in sent.items():
        sent_lines[path] = _lines(path, host)
        answer = _send(ctx, dns, sent_lines[path])
        assert answer == (200, reply), (
            f"GET {path} with Host {host!r} answered {answer!r}, expected (200, {reply!r})")

    def _both():
        recs = _logged(logs, group, tag, since_ms)
        return {p: [r for r in recs if r.get("httpRequest", {}).get("uri") == p] for p in sent}

    found = _poll(ctx, _both, lambda g: all(g.values()), timeout_s=600,
                  what=f"log records for both Host variants in {group}")
    for path, host in sent.items():
        recs = found[path]
        assert len(recs) == 1, f"{path!r} was logged {len(recs)} times, expected once"
        rec = recs[0]
        assert (rec["action"], rec["terminatingRuleId"]) == ("ALLOW", "Default_Action"), (
            f"{path!r} record terminates as {rec['action']!r}/{rec['terminatingRuleId']!r}")
        logged = [(h["name"].lower(), h["value"]) for h in rec["httpRequest"]["headers"]]
        hosts = [v for n, v in logged if n == "host"]
        assert hosts == [host], f"{path!r} record host headers are {hosts!r}, expected [{host!r}]"
        assert not any(n.startswith("x-forwarded-") for n, _ in logged), (
            f"{path!r} record carries forwarding headers the client never sent: {logged!r}")
        expected = sorted(
            (line.split(": ", 1)[0].lower(), line.split(": ", 1)[1])
            for line in sent_lines[path][1:])
        assert sorted(logged) == expected, (
            f"{path!r} record headers are {sorted(logged)!r}, expected exactly the sent "
            f"{expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
