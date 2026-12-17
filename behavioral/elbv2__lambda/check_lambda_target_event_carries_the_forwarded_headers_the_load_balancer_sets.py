"""lambda-target-event-carries-the-forwarded-headers-the-load-balancer-sets."""
from __future__ import annotations

import http.client
import io
import ipaddress
import json
import re
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-event-carries-the-forwarded-headers-the-load-balancer-sets"
GROUP = "data-plane"
SERVICES = ["elbv2", "lambda"]

_TARGET_SOURCE = """
import json


def handler(event, context):
    return {"statusCode": 200, "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json"}, "body": json.dumps(event)}
"""

_TRACE_ROOT = re.compile(r"Root=1-[0-9a-f]{8}-[0-9a-f]{24}")
_CLIENT_HOP = "198.51.100.7"

_TAGS = [{"Key": "sim2real", "Value": "elbv2-lambda"}]

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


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


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _poll(ctx, read, done, want_s, what):
    """Read until ``done(value)``; back off from 2 s, and raise naming the last value when time is up."""
    deadline = time.monotonic() + _budget(ctx, want_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {want_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _ingress_group(ctx, ec2, vpc_id):
    """A security group admitting only the runner to port 80; deleted once no interface uses it."""
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-alb-"),
        Description="sim2real ALB listener ingress from the runner",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": list(_TAGS)}],
    )["GroupId"]

    def _drop():
        # The load balancer's interfaces hold the group for a while after it is deleted.
        _poll(ctx, lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [sg_id]}])["NetworkInterfaces"],
            lambda enis: not enis, 600, "load balancer interfaces released")
        _teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")()

    ctx.on_cleanup(_drop)
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()],
    }])
    return sg_id


def _function(ctx, source):
    """A Python function running ``source`` under a role that grants it nothing."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-xsvc-fnrole-")[:64]
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=list(_TAGS))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", source)
    name = ctx.unique_name("sim2real-xsvc-target-")[:64]
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
                Tags={t["Key"]: t["Value"] for t in _TAGS})
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 + attempt)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, created["FunctionArn"]


def _fetch(host, port, path, headers=(), conn=None):
    """One HTTP/1.1 GET; ``headers`` is a sequence of pairs, so a name may repeat."""
    own = conn is None
    conn = conn or http.client.HTTPConnection(host, port, timeout=20)
    try:
        conn.putrequest("GET", path, skip_accept_encoding=True)
        for key, value in headers:
            conn.putheader(key, value)
        conn.endheaders()
        resp = conn.getresponse()
        return resp, resp.read()
    finally:
        if own:
            conn.close()


def _serving_status(host, port):
    try:
        return _fetch(host, port, "/ready")[0].status
    except (OSError, http.client.HTTPException):
        return None  # the name is not published yet, or the listener is not serving yet


def _alb_in_front_of(ctx, source):
    """An internet-facing ALB whose HTTP:80 listener forwards to ``source`` as its Lambda target."""
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    lam = ctx.client("lambda")
    net = ctx.network()
    sg_id = _ingress_group(ctx, ec2, net.vpc_id)
    fn_name, fn_arn = _function(ctx, source)
    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-xsvc-tg-")[:32].rstrip("-"), TargetType="lambda",
        Tags=list(_TAGS))["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    lam.add_permission(FunctionName=fn_name, StatementId="alb-target-group",
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com",
                       SourceArn=tg_arn, SourceAccount=ctx.account)
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            break
        except ClientError as exc:
            # RegisterTargets checks the invoke grant, which takes a moment to apply.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(2 + attempt)
    lb = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-lb-")[:32].rstrip("-"), Type="application",
        Scheme="internet-facing", Subnets=net.subnet_ids[:2], SecurityGroups=[sg_id],
        Tags=list(_TAGS))["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]

    def _drop_lb():
        _teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=lb_arn), "LoadBalancerNotFound")()
        elb.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_drop_lb, holds_earlier=True)
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener_arn),
                             "ListenerNotFound"))
    state = _poll(ctx, lambda: elb.describe_load_balancers(
        LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"],
        lambda code: code in ("active", "failed"), 600, "load balancer provisioning")
    assert state == "active", f"the load balancer ended provisioning as {state!r}, expected 'active'"
    parts = urllib.parse.urlsplit(ctx.endpoint_url(f"http://{lb['DNSName']}"))
    host, port = parts.hostname, parts.port or 80
    _poll(ctx, lambda: _serving_status(host, port), lambda status: status == 200, 300,
          "the listener answering 200 from the Lambda target")
    return host, port, tg_arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Every request an ALB passes to a Lambda target carries X-Amzn-Trace-Id and X-Forwarded-For, -Port
    and -Proto; a client's X-Forwarded-For is kept with the source address appended, and the client's
    X-Forwarded-Port and -Proto are replaced by the listener's.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/x-forwarded-headers.html
    """
    host, port, tg_arn = _alb_in_front_of(ctx, _TARGET_SOURCE)
    runner_nets = [ipaddress.ip_network(cidr) for cidr in ctx.ingress_cidrs()]

    def from_runner(addr):
        return any(ipaddress.ip_address(addr) in net for net in runner_nets)

    resp, raw = _fetch(host, port, "/forwarded/plain")
    assert resp.status == 200, f"a plain request answered {resp.status}: {raw[:200]!r}"
    event = json.loads(raw)
    assert event["requestContext"]["elb"]["targetGroupArn"] == tg_arn, (
        f"the event names target group {event['requestContext']!r}, not the one forwarding to it")
    plain = event["headers"]
    missing = [k for k in ("x-amzn-trace-id", "x-forwarded-for", "x-forwarded-port",
                           "x-forwarded-proto") if k not in plain]
    assert not missing, f"the event lacks {missing!r}; it carried {sorted(plain)!r}"
    assert from_runner(plain["x-forwarded-for"]), (
        f"x-forwarded-for {plain['x-forwarded-for']!r} is not one address inside the runner's "
        f"egress ranges {ctx.ingress_cidrs()!r}")
    assert (plain["x-forwarded-port"], plain["x-forwarded-proto"]) == ("80", "http"), (
        f"forwarded port/proto were {plain['x-forwarded-port']!r}/{plain['x-forwarded-proto']!r}, "
        f"expected '80'/'http' for an HTTP:80 listener")
    assert _TRACE_ROOT.fullmatch(plain["x-amzn-trace-id"]), (
        f"x-amzn-trace-id {plain['x-amzn-trace-id']!r} is not a generated Root=1-<time>-<id>")

    resp, raw = _fetch(host, port, "/forwarded/client-set", headers=[
        ("X-Forwarded-For", _CLIENT_HOP), ("X-Forwarded-Proto", "https"),
        ("X-Forwarded-Port", "8443")])
    assert resp.status == 200, f"a request with client forwarded headers answered {resp.status}"
    client_set = json.loads(raw)["headers"]
    hops = [hop.strip() for hop in client_set["x-forwarded-for"].split(",")]
    assert len(hops) == 2 and hops[0] == _CLIENT_HOP and from_runner(hops[1]), (
        f"x-forwarded-for {client_set['x-forwarded-for']!r}: expected the client's {_CLIENT_HOP!r} "
        f"followed by the source address from {ctx.ingress_cidrs()!r}")
    assert (client_set["x-forwarded-port"], client_set["x-forwarded-proto"]) == ("80", "http"), (
        f"the client's port/proto reached the target as {client_set['x-forwarded-port']!r}/"
        f"{client_set['x-forwarded-proto']!r}, expected the listener's '80'/'http'")
    assert _TRACE_ROOT.fullmatch(client_set["x-amzn-trace-id"]), (
        f"x-amzn-trace-id {client_set['x-amzn-trace-id']!r} is not a generated Root field")
    assert client_set["x-amzn-trace-id"] != plain["x-amzn-trace-id"], (
        "two requests reached the target with the same generated trace id")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
