"""hop-by-hop-headers-from-a-lambda-target-are-not-honored."""
from __future__ import annotations

import http.client
import io
import json
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hop-by-hop-headers-from-a-lambda-target-are-not-honored"
GROUP = "data-plane"
SERVICES = ["elbv2", "lambda"]

_BODY = "hop-body-0123"

_TARGET_SOURCE = f"""
import json


def handler(event, context):
    if event["path"] == "/hop":
        return {{"statusCode": 200, "isBase64Encoded": False, "body": {_BODY!r},
                "headers": {{"Content-Type": "text/plain", "Connection": "close",
                            "Transfer-Encoding": "chunked", "X-Kept": "yes"}}}}
    return {{"statusCode": 200, "isBase64Encoded": False,
            "headers": {{"Content-Type": "application/json"}}, "body": json.dumps(event)}}
"""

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
    """An ALB does not honor Connection: close or Transfer-Encoding: chunked from a Lambda target: the
    client gets a length-delimited body on a connection that serves the next request, plus the other headers.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    host, port, _tg = _alb_in_front_of(ctx, _TARGET_SOURCE)
    conn = http.client.HTTPConnection(host, port, timeout=20)
    ctx.on_cleanup(conn.close)
    resp, raw = _fetch(host, port, "/hop", conn=conn)
    assert resp.status == 200, f"the hop-by-hop response answered {resp.status}: {raw[:200]!r}"
    assert raw == _BODY.encode(), f"the client read {raw!r}, expected {_BODY!r}"
    framing = (resp.getheader("Transfer-Encoding"), resp.chunked, resp.getheader("Content-Length"))
    assert framing == (None, False, str(len(_BODY))), (
        f"Transfer-Encoding/chunked/Content-Length were {framing!r}, expected a {len(_BODY)}-byte "
        f"length-delimited body")
    assert resp.getheader("X-Kept") == "yes", (
        f"the target's end-to-end header did not arrive: {resp.getheaders()!r}")
    assert (resp.getheader("Connection") or "").lower() != "close" and conn.sock is not None, (
        f"the target's Connection: close reached the client: {resp.getheaders()!r}")
    local = conn.sock.getsockname()
    try:
        again, raw = _fetch(host, port, "/after", conn=conn)
    except (ConnectionError, http.client.HTTPException) as exc:
        raise AssertionError(f"the connection closed after the hop-by-hop response: {exc!r}") from exc
    assert again.status == 200 and json.loads(raw)["path"] == "/after", (
        f"the next request on the connection answered {again.status}: {raw[:200]!r}")
    assert conn.sock is not None and conn.sock.getsockname() == local, (
        "the next request needed a new connection, so the target's Connection: close was applied")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
