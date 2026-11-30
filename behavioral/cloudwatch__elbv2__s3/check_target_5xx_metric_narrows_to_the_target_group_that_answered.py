"""target-5xx-metric-narrows-to-the-target-group-that-answered."""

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

CHECK = "target-5xx-metric-narrows-to-the-target-group-that-answered"
GROUP = "alb-metrics"
SERVICES = ["cloudwatch", "elbv2", "s3"]
_RUN_HEADER = "X-Sim2real-Run"
_TAGS = [{"Key": "sim2real", "Value": "api-and-observability"}]
#: An ALB takes ~100 s to leave `provisioning` (measured). Declared > 300 s so the suite budget
#: lifts to 1800 s; it is a ceiling to FAIL at, never an asserted latency.
_ACTIVE_DEADLINE_S = 420

#: The backend, as a Lambda target: its routes (POST
#: /jobInstance/updateStatus and /health answer 200 "ok", anything else 500 "Not Found"), plus a
#: /crash route that raises, which is what an ELB-originated 5XX needs.
_HANDLER_SRC = """
def handler(event, context):
    method, path = event.get("httpMethod"), event.get("path")
    if path == "/health":
        return {"statusCode": 200, "body": "ok"}
    if method == "POST" and path == "/jobInstance/updateStatus":
        return {"statusCode": 200, "body": "ok"}
    if path == "/crash":
        raise RuntimeError("tigris backend crashed")
    return {"statusCode": 500, "body": "Not Found"}
"""

_METRIC_DEADLINE_S = 600


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
@tags("axis:happy-path", "concern:metrics", "concern:data-plane", "plane:data", "dp:endpoint", "timing:real-time")
def run(ctx) -> None:
    """With two target groups behind one ALB, HTTPCode_Target_5XX_Count under the
    LoadBalancer+TargetGroup dimensions counts only what that group answered, and the LoadBalancer
    dimension alone counts the sum.
    """
    cw, elb, lam = ctx.client("cloudwatch"), ctx.client("elbv2"), ctx.client("lambda")
    tok = ctx.unique_name("sim2real-alb-")
    run_id = ctx.unique_name("sim2real-run-")
    other = _lambda_backend(ctx, tok)              # TG-B: everything else
    jobs = elb.create_target_group(Name=tok + "-j", TargetType="lambda",
                                   Tags=list(_TAGS))["TargetGroups"][0]
    jobs_arn = jobs["TargetGroupArn"]                # TG-A: /jobInstance/*
    ctx.on_cleanup(lambda: _drop_tg(elb, jobs_arn))
    lam.add_permission(FunctionName=tok, StatementId="alb-invoke-jobs", Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com", SourceArn=jobs_arn)
    _poll(lambda: _try_register(elb, jobs_arn, other["fn"]), lambda c: c == _SUCCEEDED,
          timeout_s=120, description="registering the function in the second target group")
    alb = _new_alb(ctx, tok)
    _route(ctx, alb, other["tg"], run_id)
    elb.create_rule(ListenerArn=alb["listener"], Priority=5, Conditions=[
        {"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": _RUN_HEADER, "Values": [run_id]}},
        {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/jobInstance/*"]}}],
        Actions=[{"Type": "forward", "TargetGroupArn": jobs_arn}])
    _serving(ctx, alb, run_id)
    start = datetime.now(timezone.utc) - timedelta(minutes=10)

    a = [_call(ctx, alb, "POST", "/jobInstance/", run_id)[0] for _ in range(5)]
    a += [_call(ctx, alb, "POST", "/jobInstance/updateStatus", run_id)[0] for _ in range(2)]
    b = [_call(ctx, alb, "POST", "/status", run_id)[0] for _ in range(3)]
    assert (a, b) == ([500] * 5 + [200] * 2, [500] * 3), f"the requests answered {a!r} / {b!r}"
    lb = {"LoadBalancer": alb["dim"]}
    jobs_dim = {**lb, "TargetGroup": jobs_arn.split(":")[-1]}
    other_dim = {**lb, "TargetGroup": other["tg_dim"]}

    def counts():
        return (_metric(cw, "HTTPCode_Target_5XX_Count", jobs_dim, start)[0],
                _metric(cw, "HTTPCode_Target_5XX_Count", other_dim, start)[0],
                _metric(cw, "HTTPCode_Target_5XX_Count", lb, start)[0])

    got = _poll(counts, lambda c: c[0] >= 5 and c[1] >= 3 and c[2] >= 8,
                timeout_s=_METRIC_DEADLINE_S, interval_s=15,
                description="per-target-group 5XX counts reaching what each group answered")
    assert got == (5, 3, 8), (
        f"/jobInstance/* group answered 5 x 500, the other 3 x 500; (jobs, other, load balancer) "
        f"HTTPCode_Target_5XX_Count read {got!r}")
    jobs_2xx = _metric(cw, "HTTPCode_Target_2XX_Count", jobs_dim, start)[0]
    assert jobs_2xx == 2, f"the /jobInstance/* group answered 2 x 200, its 2XX count reads {jobs_2xx!r}"


_SUCCEEDED = "<succeeded>"


def _try_register(elb, tg_arn: str, fn: str) -> str:
    """_SUCCEEDED once registered; the refusal's code while the fresh invoke permission
    propagates."""
    try:
        elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn}])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessDenied":
            raise
        return "AccessDenied"
    return _SUCCEEDED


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


def _new_alb(ctx, tok: str) -> dict:
    """An internet-facing ALB in the run's network behind a minted security group admitting only
    the runner on port 80. The SG's delete is registered first, so LIFO deletes the ALB, waits for
    it to be gone, and only then retries the SG past the DependencyViolation its released ENIs hold
    for a few seconds."""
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
                                  Tags=list(_TAGS))
    lb = lb["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_alb(elb, arn))
    return {"arn": arn, "dns": lb["DNSName"], "name": tok,
            "dim": arn.split(":loadbalancer/", 1)[1]}


def _drop_alb(elb, arn: str) -> None:
    """Delete the listeners FIRST (measured: a target group can stay ResourceInUse for over 120 s
    after its load balancer is gone when the listener goes down with it), then the load balancer;
    wait until it is no longer described, or raise."""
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
            time.sleep(10)  # the deleted ALB's ENIs are released asynchronously


def _lambda_backend(ctx, tok: str) -> dict:
    """A Lambda target group whose function serves the backend routes below.

    Created BEFORE the ALB, so LIFO deletes the ALB (and its listener) first and the target group
    is no longer in use when its own delete runs. The role carries no policy at all: the handler
    needs none, and with no logs:CreateLogGroup the function never creates a log group to leak."""
    iam, lam, elb = ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2")
    role = iam.create_role(RoleName=tok, Tags=list(_TAGS), AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                "Principal": {"Service": "lambda.amazonaws.com"},
                                                "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=tok))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER_SRC)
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
    _poll(lambda: lam.get_function_configuration(FunctionName=tok)["State"],
          lambda s: s in ("Active", "Failed"), timeout_s=120,
          description=f"function {tok} leaving Pending")
    tg = elb.create_target_group(Name=tok, TargetType="lambda", HealthCheckEnabled=True,
                                 HealthCheckPath="/health", HealthCheckIntervalSeconds=35,
                                 HealthyThresholdCount=2, UnhealthyThresholdCount=2,
                                 Tags=list(_TAGS))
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
    return {"fn": fn, "tg": tg_arn, "tg_dim": tg_arn.split(":")[-1]}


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


def _route(ctx, alb: dict, tg_arn: str, run_id: str, path_patterns=None) -> None:
    """Listener :80 whose DEFAULT is a fixed 404 and whose one rule forwards only requests that carry
    this run's header. An internet-facing ALB in a shared account receives scanner traffic; this
    keeps every target-originated status and every target metric this check's own."""
    elb = ctx.client("elbv2")
    listener = elb.create_listener(
        LoadBalancerArn=alb["arn"], Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "no route"}}])
    alb["listener"] = listener["Listeners"][0]["ListenerArn"]
    conditions = [{"Field": "http-header", "HttpHeaderConfig": {
        "HttpHeaderName": _RUN_HEADER, "Values": [run_id]}}]
    if path_patterns:
        conditions.append({"Field": "path-pattern", "PathPatternConfig": {"Values": path_patterns}})
    elb.create_rule(ListenerArn=alb["listener"], Priority=10, Conditions=conditions,
                    Actions=[{"Type": "forward", "TargetGroupArn": tg_arn}])

def _call(ctx, alb: dict, method: str, path: str, run_id: str, agent: str | None = None):
    """One request to the ALB's published DNS name through ctx.endpoint_route; (status, body),
    0 when nothing answered."""
    url, route = ctx.endpoint_route(f"http://{alb['dns']}{path}")
    headers = {_RUN_HEADER: run_id, "User-Agent": agent or run_id, **route}
    req = urllib.request.Request(url, method=method,
                                 data=b"" if method == "POST" else None,
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")
    except (urllib.error.URLError, OSError):
        return 0, ""


def _serving(ctx, alb: dict, run_id: str) -> int:
    """Poll the ALB to `active`, then until a routed GET /health answers 200. Returns how many of
    those warm-up GETs reached the target and answered 200 (they count in the target metrics)."""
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

def _metric(cw, name: str, dims: dict, start, stat: str = "Sum") -> tuple[float, int]:
    """(aggregate, datapoint count) of AWS/ApplicationELB `name` over [start, now], Period 60."""
    pts = cw.get_metric_statistics(
        Namespace="AWS/ApplicationELB", MetricName=name,
        Dimensions=[{"Name": k, "Value": v} for k, v in dims.items()],
        StartTime=start, EndTime=datetime.now(timezone.utc) + timedelta(minutes=1),
        Period=60, Statistics=[stat])["Datapoints"]
    return sum(p[stat] for p in pts), len(pts)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
