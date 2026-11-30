"""access-log-lambda-target-entries-carry-the-function-status-and-no-target-address."""

from __future__ import annotations

import gzip
import io
import json
import re
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-lambda-target-entries-carry-the-function-status-and-no-target-address"
GROUP = "access-log-delivery"
SERVICES = ["cloudwatch", "elbv2", "s3"]
_LOG_DELIVERY_PRINCIPAL = "logdelivery.elasticloadbalancing.amazonaws.com"
_RUN_HEADER = "X-Sim2real-Run"
#: An ALB takes ~100 s to leave `provisioning`. Declared > 300 s so the suite budget lifts to
#: 1800 s; it is a ceiling to FAIL at, never an asserted latency.
_ACTIVE_DEADLINE_S = 420
#: ALB delivers access logs on 5-minute boundaries; a ceiling to FAIL at, never an asserted latency.
_LOG_DEADLINE_S = 900
_SECONDS = re.compile(r"^\d+\.\d{3}$")

#: POST /jobInstance/updateStatus and /health answer 200 "ok"; any other route answers 500.
_HANDLER_SRC = """
def handler(event, context):
    method, path = event.get("httpMethod"), event.get("path")
    if path == "/health":
        return {"statusCode": 200, "body": "ok"}
    if method == "POST" and path == "/jobInstance/updateStatus":
        return {"statusCode": 200, "body": "ok"}
    return {"statusCode": 500, "body": "Not Found"}
"""

# timing:real-time — buffer: 161 s https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html
@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "plane:data",
      "dp:endpoint", "timing:real-time")
def run(ctx) -> None:
    """For a Lambda target the access log carries the statusCode the function returned in
    target_status_code but "-" for target:port and target:port_list, so a client's switch from 200
    to 500 is read from the status fields alone, in time order."""
    elb, s3 = ctx.client("elbv2"), ctx.client("s3")
    tok = ctx.unique_name("sim2real-alb-")
    run_id = ctx.unique_name("sim2real-run-")
    bucket = _new_bucket(ctx)
    backend = _lambda_backend(ctx, tok, _HANDLER_SRC)
    alb = _new_alb(ctx, tok)
    _enable_logs(elb, alb["arn"], bucket, "alb-5xx")
    _route(ctx, alb, backend["tg"], run_id)
    _serving(ctx, alb, run_id)

    healthy = [_call(ctx, alb, "POST", "/jobInstance/updateStatus", run_id)[0] for _ in range(6)]
    broken = [_call(ctx, alb, "POST", "/jobInstance/", run_id)[0] for _ in range(9)]
    assert (healthy, broken) == ([200] * 6, [500] * 9), f"the client saw {healthy!r} then {broken!r}"

    log_prefix = f"alb-5xx/AWSLogs/{ctx.account}/elasticloadbalancing/{ctx.region}/"
    mine = _poll(lambda: [r for r in _log_lines(s3, bucket, log_prefix) if r[13] == run_id],
                 lambda rows: len(rows) >= 15, timeout_s=_LOG_DEADLINE_S, interval_s=20,
                 description="this run's 15 requests appearing in the delivered access logs")
    assert len(mine) == 15, f"15 requests were sent, the logs hold {len(mine)} entries for this run"

    rows = sorted(mine, key=lambda r: r[1])
    target_fields = {(r[4], r[25], r[16], r[22], r[24]) for r in rows}
    assert target_fields == {("-", "-", backend["tg"], "forward", "-")}, (
        f"every Lambda-target entry should log target:port '-', target:port_list '-', the target "
        f"group, action 'forward' and no error_reason: {target_fields!r}")
    timed = [(r[5], r[6], r[7]) for r in rows if not all(_SECONDS.match(t) for t in (r[5], r[6], r[7]))]
    assert timed == [], f"a dispatched Lambda request logs three processing times, got {timed!r}"
    seen = [(*_request_of(r), r[8], r[9]) for r in rows]
    want = ([("POST", "/jobInstance/updateStatus", "200", "200")] * 6
            + [("POST", "/jobInstance/", "500", "500")] * 9)
    assert seen == want, (
        f"in time order the entries should be 6 x 200/200 on updateStatus then 9 x 500/500 on "
        f"/jobInstance/ (elb/target status), got {seen!r}")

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


def _new_bucket(ctx) -> str:
    """A tagged log bucket whose policy lets ELB log delivery write; emptied and deleted on cleanup."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-alblogs-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # the one region that rejects an explicit LocationConstraint
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": list(_TAGS)})
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "AlbAccessLogDelivery", "Effect": "Allow",
        "Principal": {"Service": _LOG_DELIVERY_PRINCIPAL},
        "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{name}/*"}]}))
    return name


def _drop_bucket(s3, name: str) -> None:
    """Empty and delete the bucket, re-emptying while a late log object lands; anything else raises."""
    deadline = time.monotonic() + 180
    while True:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or time.monotonic() >= deadline:
                raise
            time.sleep(5)


def _enable_logs(elb, arn: str, bucket: str, prefix: str | None) -> None:
    attrs = [{"Key": "access_logs.s3.enabled", "Value": "true"},
             {"Key": "access_logs.s3.bucket", "Value": bucket}]
    if prefix is not None:
        attrs.append({"Key": "access_logs.s3.prefix", "Value": prefix})
    elb.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=attrs)


def _log_lines(s3, bucket: str, prefix: str) -> list[list[str]]:
    """Every access-log entry under ``prefix``, split on spaces honouring the quoted fields."""
    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if not obj["Key"].endswith(".log.gz"):
                continue
            raw = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            rows.extend(shlex.split(line) for line in gzip.decompress(raw).decode().splitlines()
                        if line.strip())
    return rows


def _request_of(row: list[str]) -> tuple[str, str]:
    """(method, path) from the quoted request field: "POST http://host:80/p?q HTTP/1.1"."""
    method, url = row[12].split()[:2]
    return method, urllib.parse.urlsplit(url).path


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
