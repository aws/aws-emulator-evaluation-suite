"""lambda-target-event-base64-encodes-bodies-by-content-type."""
from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-event-base64-encodes-bodies-by-content-type"
GROUP = "data-plane"
SERVICES = ['elbv2', 'lambda']

# ===== helpers =====
_THROTTLE_CODES = frozenset({
    "Throttling", "ThrottlingException", "RequestLimitExceeded",
    "RequestThrottled", "TooManyRequestsException",
})

_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _retry_throttled(fn, attempts=5):
    delays = [3, 6, 12, 24, 30]
    last = None
    for i in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
            last = exc
            time.sleep(delays[min(i, len(delays) - 1)])
    raise last


def _poll_until(probe, predicate, *, timeout_s=60, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_retrying(fn, *, gone, busy=(), timeout_s=0):
    """Teardown delete: done on success or a `gone` code; retries a `busy` code every 2 s while a
    dependency is released, up to timeout_s; raises every other failure."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone:
                return
            if code not in busy or time.monotonic() >= deadline:
                raise
        time.sleep(2)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http(ctx, url, *, method="GET", headers=None, data=None, timeout=20):
    _url, _route = ctx.endpoint_route(url)
    req = urllib.request.Request(_url, method=method, data=data, headers={**(headers or {}), **_route})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8", "replace")


def _vpc_and_subnets(ctx, num_subnets=2):
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [net.vpc_id]},
        {"Name": "subnet-id", "Values": net.subnet_ids},
    ])["Subnets"]
    per_az = {}
    for sub in sorted(subnets, key=lambda s: s["SubnetId"]):
        per_az.setdefault(sub["AvailabilityZone"], sub["SubnetId"])
    subnet_ids = [per_az[az] for az in sorted(per_az)][:num_subnets]
    assert len(subnet_ids) == num_subnets, (
        f"the run's network {net.vpc_id} exposes {len(subnet_ids)} AZ subnets, need {num_subnets}"
    )
    return net.vpc_id, subnet_ids


def _open_http_sg(ctx, vpc_id, port=80):
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real elbv2 data-plane ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": list(_TAGS)}],
    )["GroupId"]

    def _drop_sg():
        # The ALB's ENIs hold this group for a while after the load balancer is gone.
        _delete_retrying(lambda: ec2.delete_security_group(GroupId=sg_id),
                         gone={"InvalidGroup.NotFound"}, busy={"DependencyViolation"}, timeout_s=300)

    ctx.on_cleanup(_drop_sg)
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
            "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()],
        }],
    )
    return sg_id


def _create_active_alb(ctx, subnet_ids, sg_id):
    """Billable resource: waited teardown registered AT CREATION (cleanups run LIFO)."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-behav-lb-")[:32].rstrip("-")
    lb = _retry_throttled(lambda: elb.create_load_balancer(
        Name=name, Subnets=subnet_ids, SecurityGroups=[sg_id], Type="application",
        Scheme="internet-facing", Tags=list(_TAGS),
    ))["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _drop_lb():
        try:
            elb.delete_load_balancer(LoadBalancerArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                raise
            return
        for _ in range(90):
            try:
                elb.describe_load_balancers(LoadBalancerArns=[arn])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                    raise
                return
            time.sleep(2)

    ctx.on_cleanup(_drop_lb)
    lb = _poll_until(
        lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0],
        lambda x: x["State"]["Code"] in ("active", "active_impaired", "failed"),
        timeout_s=600, interval_s=10, description="load balancer reaching a terminal provisioning state",
    )
    assert lb["State"]["Code"] == "active", f"load balancer state {lb['State']!r}, expected active"
    return lb


def _create_listener(ctx, lb_arn, default_actions, port=80):
    elb = ctx.client("elbv2")
    listener = _retry_throttled(lambda: elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=port, DefaultActions=default_actions,
    ))["Listeners"][0]
    arn = listener["ListenerArn"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: elb.delete_listener(ListenerArn=arn),
                                            gone={"ListenerNotFound"}))
    return listener


_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_ECHO_SOURCE = (
    "import json\n"
    "def handler(event, context):\n"
    "    return {'statusCode': 200, 'headers': {'Content-Type': 'application/json'},\n"
    "            'body': json.dumps(event)}\n"
)


def _create_echo_function(ctx):
    """A Lambda function that answers with the event it received, and its execution role."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-behav-role-")[:64]
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=list(_TAGS))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: iam.delete_role(RoleName=role_name),
                                            gone={"NoSuchEntity"}))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _ECHO_SOURCE)
    name = ctx.unique_name("sim2real-behav-echo-")[:64]
    fn = None
    for _ in range(10):  # a new role propagates to Lambda with a short lag
        try:
            fn = lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                     Handler="index.handler", Code={"ZipFile": buf.getvalue()},
                                     Timeout=10, Tags={t["Key"]: t["Value"] for t in _TAGS})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(5)
    assert fn is not None, f"lambda {name} not created"
    ctx.on_cleanup(lambda: _delete_retrying(lambda: lam.delete_function(FunctionName=name),
                                            gone={"ResourceNotFoundException"}))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return fn["FunctionArn"], name


def _lambda_target_group(ctx, fn_arn, fn_name):
    elb = ctx.client("elbv2")
    lam = ctx.client("lambda")
    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-behav-ltg-")[:32].rstrip("-"), TargetType="lambda",
        Tags=list(_TAGS),
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                                            gone={"TargetGroupNotFound"}, busy={"ResourceInUse"},
                                            timeout_s=120))
    lam.add_permission(FunctionName=fn_name, StatementId="sim2real-elb", Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn)
    for _ in range(10):  # RegisterTargets checks the invoke permission, which propagates with a lag
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(5)
    return tg_arn

# ===== end helpers =====


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The ALB passes a request body to a Lambda target as-is only for text/*, JSON, JavaScript
    and XML content without a Content-Encoding; any other body, such as a form post, arrives
    base64-encoded with isBase64Encoded true.
    """
    import base64

    vpc_id, subnet_ids = _vpc_and_subnets(ctx)
    sg_id = _open_http_sg(ctx, vpc_id, 80)
    fn_arn, fn_name = _create_echo_function(ctx)
    tg_arn = _lambda_target_group(ctx, fn_arn, fn_name)
    lb = _create_active_alb(ctx, subnet_ids, sg_id)
    _create_listener(ctx, lb["LoadBalancerArn"], [{"Type": "forward", "TargetGroupArn": tg_arn}])
    url = f"http://{lb['DNSName']}/submit"
    payload = b"name=ada&lang=en"

    def post(headers):
        def probe():
            try:
                status, _h, body = _http(ctx, url, method="POST", data=payload, headers=headers)
            except (urllib.error.URLError, OSError):
                return None
            return (status, body)
        status, body = _poll_until(probe, lambda r: r is not None and r[0] == 200, timeout_s=300,
                                   interval_s=5, description=f"a POST with {headers} answered")
        return json.loads(body)

    # Positive control: a JSON-typed body is passed as text.
    as_json = post({"Content-Type": "application/json"})
    assert as_json.get("isBase64Encoded") is False and as_json.get("body") == payload.decode(), (
        f"a JSON-typed body arrived as {as_json.get('body')!r} (isBase64Encoded={as_json.get('isBase64Encoded')!r})"
    )
    for headers in ({"Content-Type": "application/x-www-form-urlencoded"},
                    {"Content-Type": "text/plain", "Content-Encoding": "gzip"}):
        event = post(headers)
        assert event.get("isBase64Encoded") is True, (
            f"a body sent with {headers} arrived with isBase64Encoded={event.get('isBase64Encoded')!r}"
            f" and body {event.get('body')!r}"
        )
        assert base64.b64decode(event["body"]) == payload, (
            f"the base64 body sent with {headers} decodes to {base64.b64decode(event['body'])!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
