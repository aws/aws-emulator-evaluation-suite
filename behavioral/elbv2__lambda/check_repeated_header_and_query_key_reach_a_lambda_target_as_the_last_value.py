"""repeated-header-and-query-key-reach-a-lambda-target-as-the-last-value."""
from __future__ import annotations

import http.client
import io
import json
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeated-header-and-query-key-reach-a-lambda-target-as-the-last-value"
GROUP = "data-plane"
SERVICES = ["elbv2", "lambda"]

_TARGET_SOURCE = """
import json


def handler(event, context):
    return {"statusCode": 200, "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json"}, "body": json.dumps(event)}
"""

_MULTI_KEY = "lambda.multi_value_headers.enabled"
_PATH = "/repeat?k=first&k=last&solo=one"
_HEADERS = [("X-Repeat", "first"), ("X-Repeat", "last"), ("Cookie", "a=1"), ("Cookie", "b=2")]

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
    """With multi-value headers off, a header or query key the client repeats reaches a Lambda target as
    the last value sent; turning the attribute on shows the ALB had received every value, in order.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    host, port, tg_arn = _alb_in_front_of(ctx, _TARGET_SOURCE)
    attrs = {a["Key"]: a["Value"] for a in
             elb.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]}
    assert attrs.get(_MULTI_KEY) == "false", f"a new Lambda target group has {_MULTI_KEY}={attrs!r}"

    resp, raw = _fetch(host, port, _PATH, headers=_HEADERS)
    assert resp.status == 200, f"the repeated-value request answered {resp.status}: {raw[:200]!r}"
    single = json.loads(raw)
    assert single["queryStringParameters"] == {"k": "last", "solo": "one"}, (
        f"queryStringParameters were {single['queryStringParameters']!r}, expected k='last'")
    got = (single["headers"].get("x-repeat"), single["headers"].get("cookie"))
    assert got == ("last", "b=2"), f"x-repeat/cookie reached the target as {got!r}, expected the last"
    assert "multiValueHeaders" not in single and "multiValueQueryStringParameters" not in single, (
        f"multi-value keys appeared with the attribute off: {sorted(single)!r}")

    elb.modify_target_group_attributes(TargetGroupArn=tg_arn,
                                       Attributes=[{"Key": _MULTI_KEY, "Value": "true"}])

    def event():
        return json.loads(_fetch(host, port, _PATH, headers=_HEADERS)[1])

    multi = _poll(ctx, event, lambda ev: "multiValueQueryStringParameters" in ev, 300,
                  "the event switching to multi-value keys")
    assert multi["multiValueQueryStringParameters"] == {"k": ["first", "last"], "solo": ["one"]}, (
        f"multi-value query was {multi['multiValueQueryStringParameters']!r}")
    got = (multi["multiValueHeaders"].get("x-repeat"), multi["multiValueHeaders"].get("cookie"))
    assert got == (["first", "last"], ["a=1", "b=2"]), (
        f"multi-value x-repeat/cookie were {got!r}, expected both values the client sent")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
