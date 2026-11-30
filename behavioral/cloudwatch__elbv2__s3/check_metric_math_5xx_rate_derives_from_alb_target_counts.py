"""metric-math-5xx-rate-derives-from-alb-target-counts."""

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

CHECK = "metric-math-5xx-rate-derives-from-alb-target-counts"
GROUP = "alb-metrics"
SERVICES = ["cloudwatch", "elbv2", "s3"]
_RUN_HEADER = "X-Sim2real-Run"
#: An ALB takes ~100 s to leave `provisioning` (measured). Declared > 300 s so the suite budget
#: lifts to 1800 s; it is a ceiling to FAIL at, never an asserted latency.
_ACTIVE_DEADLINE_S = 420

#: The backend, as a Lambda target: the routes of the scenario's tigris-api container verbatim (POST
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


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-cloudwatch-metrics.html
@tags("axis:happy-path", "concern:metrics", "concern:data-plane", "plane:data", "dp:endpoint", "timing:real-time")
def run(ctx) -> None:
    """GetMetricData's `100 * m1 / m2` over the ALB's HTTPCode_Target_5XX_Count and RequestCount
    equals, minute by minute, the ratio of the two returned series, which sum to the requests sent.
    """
    cw = ctx.client("cloudwatch")
    tok = ctx.unique_name("sim2real-alb-")
    run_id = ctx.unique_name("sim2real-run-")
    backend = _lambda_backend(ctx, tok)
    alb = _new_alb(ctx, tok)
    _route(ctx, alb, backend["tg"], run_id)
    warm = _serving(ctx, alb, run_id)
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=10)

    sent = [_call(ctx, alb, "POST", "/jobInstance/updateStatus", run_id)[0] for _ in range(2)]
    sent += [_call(ctx, alb, "POST", "/jobInstance/", run_id)[0] for _ in range(6)]
    assert sent == [200] * 2 + [500] * 6, f"the requests answered {sent!r}"
    total = warm + 8
    lb = {"LoadBalancer": alb["dim"]}
    tg = {**lb, "TargetGroup": backend["tg_dim"]}

    def stat(name, dims):
        return {"Metric": {"Namespace": "AWS/ApplicationELB", "MetricName": name,
                           "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()]},
                "Period": 60, "Stat": "Sum"}

    def query():
        res = cw.get_metric_data(StartTime=start,
                                 EndTime=datetime.now(timezone.utc) + timedelta(minutes=1),
                                 MetricDataQueries=[
                                     {"Id": "m1", "MetricStat": stat("HTTPCode_Target_5XX_Count", lb)},
                                     {"Id": "m2", "MetricStat": stat("RequestCount", tg)},
                                     {"Id": "rate", "Expression": "100 * m1 / m2"}])
        return {r["Id"]: dict(zip(r["Timestamps"], r["Values"])) for r in res["MetricDataResults"]}

    got = _poll(query, lambda r: sum(r["m1"].values()) >= 6 and sum(r["m2"].values()) >= total,
                timeout_s=_METRIC_DEADLINE_S, interval_s=15,
                description="the 5XX and request series reaching what was sent")
    assert (sum(got["m1"].values()), sum(got["m2"].values())) == (6, total), (
        f"6 target 500s among {total} routed requests, the series sum to "
        f"({sum(got['m1'].values())!r}, {sum(got['m2'].values())!r})")
    both = sorted(set(got["m1"]) & set(got["m2"]))
    assert len(both) >= 1, f"the two series share no minute: m1 {got['m1']!r}, m2 {got['m2']!r}"
    assert sorted(got["rate"]) == both, (
        f"the expression should yield exactly the minutes both series have: {sorted(got['rate'])!r} "
        f"vs {both!r}")
    for t in both:
        want = 100 * got["m1"][t] / got["m2"][t]
        assert abs(got["rate"][t] - want) < 1e-6, (
            f"at {t.isoformat()} the expression gave {got['rate'][t]!r}, 100*{got['m1'][t]!r}/"
            f"{got['m2'][t]!r} is {want!r}")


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

_NET_TEARDOWN_S = 600.0  # a deleted ALB's ENIs hold its subnets and security group for minutes
_NET_TAGS = [{"Key": "sim2real", "Value": "api-and-observability"},
             {"Key": "sim2real:managed", "Value": "true"}]


def _network(ctx) -> tuple[str, list[str]]:
    """A minted VPC with an internet gateway and one public subnet in each of two AZs (an ALB
    needs two). Nothing pre-existing is adopted; every piece is torn down after the ALB is gone."""
    ec2 = ctx.client("ec2")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": list(_NET_TAGS)}]

    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc))
    igw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_internet_gateway", InternetGatewayId=igw))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _delete_net(ec2, "detach_internet_gateway", InternetGatewayId=igw,
                                       VpcId=vpc))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_route_table", RouteTableId=rtb))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"{ctx.region} offers availability zones {azs!r}, an ALB needs two"
    subnets = []
    for i, az in enumerate(azs[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.77.{i}.0/24", AvailabilityZone=az,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_net(ec2, "delete_subnet", SubnetId=s))
        ec2.associate_route_table(RouteTableId=rtb, SubnetId=sid)
        subnets.append(sid)
    return vpc, subnets


def _delete_net(ec2, op: str, **ident) -> None:
    """One network teardown step, retried through the DependencyViolation a deleted ALB's ENIs
    hold; already-gone is done, and anything else -- or the window running out -- raises."""
    deadline = time.monotonic() + _NET_TEARDOWN_S
    while True:
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(10)



def _new_alb(ctx, tok: str) -> dict:
    """An internet-facing ALB in a minted VPC behind a minted security group (port 80 open).

    The SG's delete is registered first, so LIFO deletes the ALB, waits for it to be gone, and only
    then retries the SG past the DependencyViolation its released ENIs hold for a few seconds."""
    ec2, elb = ctx.client("ec2"), ctx.client("elbv2")
    vpc, subnets = _network(ctx)
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real ALB 5xx diagnosis", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_sg(ec2, sg))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]}])
    lb = elb.create_load_balancer(Name=tok, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme="internet-facing", Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])
    lb = lb["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_alb(elb, arn))
    return {"arn": arn, "dns": lb["DNSName"], "name": tok, "vpc": vpc,
            "dim": arn.split(":loadbalancer/", 1)[1]}


def _drop_alb(elb, arn: str) -> None:
    """Delete the listeners FIRST (measured: a target group can stay ResourceInUse for over 120 s
    after its load balancer is gone when the listener goes down with it), then the load balancer."""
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


def _attrs(elb, arn: str) -> dict:
    return {a["Key"]: a["Value"] for a in
            elb.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]}


def _enable_logs(elb, arn: str, bucket: str, prefix: str | None) -> None:
    attrs = [{"Key": "access_logs.s3.enabled", "Value": "true"},
             {"Key": "access_logs.s3.bucket", "Value": bucket}]
    if prefix is not None:
        attrs.append({"Key": "access_logs.s3.prefix", "Value": prefix})
    elb.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=attrs)

def _lambda_backend(ctx, tok: str) -> dict:
    """A Lambda target group whose function answers exactly as the scenario's tigris-api does.

    Created BEFORE the ALB, so LIFO deletes the ALB (and its listener) first and the target group
    is no longer in use when its own delete runs. The role carries no policy at all: the handler
    needs none, and with no logs:CreateLogGroup the function never creates a log group to leak."""
    iam, lam, elb = ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2")
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=json.dumps({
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
                                     Timeout=10, MemorySize=128)["FunctionArn"]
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
                                 Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])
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
    """One request to the ALB's own DNS name (the API's answer), reached through ctx.endpoint_route.
    (status, body); 0 = no answer."""
    url, route = ctx.endpoint_route(f"http://{alb['dns']}{path}")
    req = urllib.request.Request(url, method=method,
                                 data=b"" if method == "POST" else None,
                                 headers={_RUN_HEADER: run_id, "User-Agent": agent or run_id, **route})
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
    _poll(lambda: seen.append(_call(ctx, alb, "GET", "/health", run_id, agent=run_id + "-warmup")) or seen[-1],
          lambda r: r[0] == 200, timeout_s=180, interval_s=5,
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
