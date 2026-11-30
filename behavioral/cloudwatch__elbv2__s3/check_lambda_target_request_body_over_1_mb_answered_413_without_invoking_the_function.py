"""lambda-target-request-body-over-1-mb-answered-413-without-invoking-the-function."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-request-body-over-1-mb-answered-413-without-invoking-the-function"
GROUP = "alb-data-plane"
SERVICES = ["cloudwatch", "elbv2", "s3"]
_RUN_HEADER = "X-Sim2real-Run"
#: An ALB takes ~100 s to leave `provisioning`. Declared > 300 s so the suite budget lifts to
#: 1800 s; it is a ceiling to FAIL at, never an asserted latency.
_ACTIVE_DEADLINE_S = 420
_METRIC_DEADLINE_S = 600
_ABSENCE_HOLD_S = 30.0
_UNDER = 512 * 1024        # a body the Lambda target accepts
_OVER = 3 * 512 * 1024     # over the documented 1 MB request-body limit for a Lambda target

#: Answers 200 with the byte length of the body it received.
_HANDLER_SRC = """
import base64


def handler(event, context):
    body = event.get("body") or ""
    raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode()
    return {"statusCode": 200, "headers": {"Content-Type": "text/plain"}, "body": str(len(raw))}
"""

# timing:real-time — metric: 60 s https://docs.aws.amazon.com/lambda/latest/dg/monitoring-metrics.html
@tags("axis:rejection", "concern:data-plane", "concern:metrics", "concern:negative-classes",
      "plane:data", "dp:endpoint", "timing:real-time")
def run(ctx) -> None:
    """A request body over 1 MB bound for a Lambda target is answered 413 by the load balancer and
    never invokes the function, while a 512 KB body reaches it intact; Invocations counts only those.
    """
    cw = ctx.client("cloudwatch")
    tok = ctx.unique_name("sim2real-alb-")
    run_id = ctx.unique_name("sim2real-run-")
    backend = _lambda_backend(ctx, tok, _HANDLER_SRC, health_check=False)
    alb = _new_alb(ctx, tok)
    _route(ctx, alb, backend["tg"], run_id)
    warm = _serving(ctx, alb, run_id)
    start = datetime.now(timezone.utc) - timedelta(minutes=10)

    # The oversize requests go first, so their invocations, had there been any, would be counted
    # no later than the controls that end the wait below.
    over = [_call(ctx, alb, "POST", "/upload", run_id, body=b"a" * _OVER)[0] for _ in range(2)]
    assert over == [413, 413], f"a {_OVER}-byte body to a Lambda target answered {over!r}"
    under = [_call(ctx, alb, "POST", "/upload", run_id, body=b"a" * _UNDER) for _ in range(2)]
    assert under == [(200, str(_UNDER))] * 2, (
        f"a {_UNDER}-byte body should reach the function whole, got {under!r}")

    want = warm + 2
    fn = {"FunctionName": backend["name"]}
    got = _poll(lambda: _metric(cw, "AWS/Lambda", "Invocations", fn, start)[0],
                lambda n: n >= want, timeout_s=_METRIC_DEADLINE_S, interval_s=15,
                description=f"the function's Invocations reaching the {want} requests it served")
    assert got == want, (
        f"{warm} warm-up and 2 in-limit requests reached the function and 2 oversize ones must not "
        f"have; Invocations sums to {got!r}, expected {want}")
    _assert_stays(lambda: _metric(cw, "AWS/Lambda", "Invocations", fn, start)[0], float(want),
                  hold_s=_ABSENCE_HOLD_S,
                  description=f"Invocations for {backend['name']} after the 2 oversize refusals")

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate holds; fail naming the last observation at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _assert_stays(probe, expected, *, hold_s, interval_s=10.0, description="reading"):
    """Freeze detector: probe() must keep reading exactly expected for hold_s, never later climb —
    the 413-refused requests must never show up in Invocations after a delay."""
    deadline = time.monotonic() + hold_s
    while True:
        got = probe()
        assert got == expected, (
            f"{description}: read {got!r}, expected it to stay {expected!r} for {hold_s}s")
        if time.monotonic() >= deadline:
            return
        time.sleep(interval_s)


_TAGS = [{"Key": "sim2real", "Value": "api-and-observability"},
         {"Key": "sim2real:managed", "Value": "true"}]


def _new_alb(ctx, tok: str) -> dict:
    """An internet-facing ALB in the run's network behind a minted security group admitting only
    the runner on port 80. The group's delete is registered first, so LIFO removes the ALB first."""
    ec2, elb = ctx.client("ec2"), ctx.client("elbv2")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the run's network has subnets {net.subnet_ids!r}; an ALB needs two AZs"
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real ALB 5xx diagnosis", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": list(_TAGS)}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_sg(ec2, sg))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]}])
    lb = elb.create_load_balancer(Name=tok, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme="internet-facing", Type="application",
                                  Tags=list(_TAGS))["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_alb(elb, arn))
    return {"arn": arn, "dns": lb["DNSName"], "name": tok,
            "dim": arn.split(":loadbalancer/", 1)[1]}


def _drop_alb(elb, arn: str) -> None:
    """Delete the listeners first (a target group stays in use while one points at it), then the
    load balancer, and wait until it is no longer described; a delete that never lands raises."""
    try:
        for listener in elb.describe_listeners(LoadBalancerArn=arn)["Listeners"]:
            elb.delete_listener(ListenerArn=listener["ListenerArn"])
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"load balancer {arn} still described 300s after its delete")


def _drop_sg(ec2, sg: str) -> None:
    deadline = time.monotonic() + 300
    while True:
        try:
            ec2.delete_security_group(GroupId=sg)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(10)  # the deleted ALB's network interfaces are released asynchronously


def _lambda_backend(ctx, tok: str, source: str, *, health_check: bool = True) -> dict:
    """A Lambda target group whose function runs ``source``; created BEFORE the ALB, so LIFO
    deletes the ALB and its listener first. The role carries no policy, so the function never
    creates a log group."""
    iam, lam, elb = ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2")
    role = iam.create_role(RoleName=tok, Tags=list(_TAGS), AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                "Principal": {"Service": "lambda.amazonaws.com"},
                                                "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=tok))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", source)
    deadline = time.monotonic() + 120
    while True:
        try:
            fn = lam.create_function(FunctionName=tok, Runtime="python3.12", Role=role,
                                     Handler="index.handler", Code={"ZipFile": buf.getvalue()},
                                     Timeout=10, MemorySize=128, Tags=dict(
                                         (t["Key"], t["Value"]) for t in _TAGS))["FunctionArn"]
            break
        except ClientError as exc:
            # a fresh role is not assumable by Lambda for a few seconds: retry that refusal only
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" \
                    or time.monotonic() >= deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=tok))
    state = _poll(lambda: lam.get_function_configuration(FunctionName=tok)["State"],
                  lambda s: s in ("Active", "Failed"), timeout_s=120,
                  description=f"function {tok} leaving Pending")
    assert state == "Active", f"function {tok} reached {state!r}, not Active"
    health = ({"HealthCheckEnabled": True, "HealthCheckPath": "/health",
               "HealthCheckIntervalSeconds": 35, "HealthyThresholdCount": 2,
               "UnhealthyThresholdCount": 2} if health_check else {"HealthCheckEnabled": False})
    tg = elb.create_target_group(Name=tok, TargetType="lambda", Tags=list(_TAGS), **health)
    tg_arn = tg["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _drop_tg(elb, tg_arn))
    lam.add_permission(FunctionName=tok, StatementId="alb-invoke", Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn)
    deadline = time.monotonic() + 120
    while True:
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn}])
            break
        except ClientError as exc:
            # the resource policy just granted is read eventually-consistently: retry that only
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
                raise
            time.sleep(3)
    return {"fn": fn, "name": tok, "tg": tg_arn, "tg_dim": tg_arn.split(":")[-1]}


def _drop_tg(elb, arn: str) -> None:
    deadline = time.monotonic() + 300
    while True:
        try:
            elb.delete_target_group(TargetGroupArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or time.monotonic() >= deadline:
                raise
            time.sleep(5)


def _route(ctx, alb: dict, tg_arn: str, run_id: str) -> None:
    """Listener :80 whose default is a fixed 404 and whose one rule (priority 10) forwards only
    requests carrying this run's header, so every target-side status and metric is this check's."""
    elb = ctx.client("elbv2")
    listener = elb.create_listener(
        LoadBalancerArn=alb["arn"], Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "no route"}}])
    alb["listener"] = listener["Listeners"][0]["ListenerArn"]
    elb.create_rule(ListenerArn=alb["listener"], Priority=10,
                    Conditions=[{"Field": "http-header", "HttpHeaderConfig": {
                        "HttpHeaderName": _RUN_HEADER, "Values": [run_id]}}],
                    Actions=[{"Type": "forward", "TargetGroupArn": tg_arn}])


def _call(ctx, alb: dict, method: str, path: str, run_id: str, agent: str | None = None,
          body: bytes | None = None):
    """One request to the ALB's published DNS name through ctx.endpoint_route; (status, body),
    0 when nothing answered."""
    url, route = ctx.endpoint_route(f"http://{alb['dns']}{path}")
    data = body if body is not None else (b"" if method == "POST" else None)
    headers = {_RUN_HEADER: run_id, "User-Agent": agent or run_id, **route}
    if body is not None:
        headers["Content-Type"] = "text/plain"
    req = urllib.request.Request(url, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")
    except (urllib.error.URLError, OSError):
        return 0, ""


def _serving(ctx, alb: dict, run_id: str) -> int:
    """Poll the ALB to `active`, then until a routed GET /health answers 200. Returns how many of
    those warm-up GETs reached the target and answered 200."""
    elb = ctx.client("elbv2")
    state = _poll(lambda: elb.describe_load_balancers(LoadBalancerArns=[alb["arn"]])
                  ["LoadBalancers"][0]["State"]["Code"],
                  lambda s: s in ("active", "failed"), timeout_s=_ACTIVE_DEADLINE_S, interval_s=5,
                  description=f"ALB {alb['name']} leaving provisioning")
    assert state == "active", f"ALB {alb['name']} reached {state!r}, not active"
    seen = []
    _poll(lambda: seen.append(_call(ctx, alb, "GET", "/health", run_id, agent=run_id + "-warmup"))
          or seen[-1], lambda r: r[0] == 200, timeout_s=180, interval_s=5,
          description=f"a routed GET /health through {alb['dns']!r} answering 200")
    return sum(1 for status, _ in seen if status == 200)


def _metric(cw, namespace: str, name: str, dims: dict, start, stat: str = "Sum") -> tuple[float, int]:
    """(aggregate, datapoint count) of ``namespace``/``name`` over [start, now], Period 60."""
    pts = cw.get_metric_statistics(
        Namespace=namespace, MetricName=name,
        Dimensions=[{"Name": k, "Value": v} for k, v in dims.items()],
        StartTime=start, EndTime=datetime.now(timezone.utc) + timedelta(minutes=1),
        Period=60, Statistics=[stat])["Datapoints"]
    return sum(p[stat] for p in pts), len(pts)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
