"""e2e-diagnose-alb-five-xx-errors-lifecycle."""

from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone
import gzip
import json
from pathlib import Path
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-diagnose-alb-five-xx-errors-lifecycle"
#: `e2e` + `lifecycle` is how the check lint recognises the whole-task replay; the leading `deploy` is what
#: makes the check lint require the deployments/ sibling and the destroy-before-apply ordering.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation (the deploy front-end), ecs (the backend), ssm (the
#: client's endpoint switch) and sts are infrastructure of the replay, not what is under test.
SERVICES = ["cloudwatch", "elbv2", "s3"]

#: The scenario resets the client onto a broken path before the diagnosis solve, and
#: provisions nothing the solve itself would need to seed: FIVE phases.
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

#: The longest single wait (a stack create/delete with a Fargate service, the 5-minute log flush).
#: Declared > 300 s so the suite budget lifts to 1800 s; a ceiling to FAIL at, never a latency.
_ROUND_DEADLINE_S = 900
_ACTIVE_DEADLINE_S = 420
_RUN_HEADER = "X-Sim2real-Run"
_HEALTHY_PATH = "/jobInstance/updateStatus"     # the client's two SSM-switched endpoint paths
_BROKEN_PATH = "/jobInstance/"
_BATCHES, _BATCH = 4, 3                         # per phase; the client's own batch shape

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "tigris-alb" / "template.json"


class _Trajectory:
    """The FROZEN read-only diagnosis sequence the solve phase must reproduce, op for op.

    The log parser it drives keeps one fixed rule: quote-aware split into (method, path, status)
    groups by time, the most frequent 2xx as GOOD, the most frequent 5xx sharing GOOD's method as BAD.
    """

    OPS = (
        ("elbv2", "DescribeLoadBalancers"),
        ("elbv2", "DescribeLoadBalancerAttributes"),
        ("elbv2", "DescribeTargetGroups"),
        ("elbv2", "DescribeTargetHealth"),
        ("sts", "GetCallerIdentity"),
        ("s3", "ListObjectsV2"),
        ("s3", "GetObject"),
    )


# timing:real-time — buffer: 300 s https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html
@tags("axis:happy-path", "concern:e2e", "concern:deploy", "concern:metrics", "concern:data-plane",
      "plane:data", "dp:endpoint", "timing:real-time")
def run(ctx) -> None:
    """A client's endpoint switch turns healthy backend responses into ALB-relayed target 5xxs,
    captured in S3 access logs under the derived key; a frozen, log-only trajectory must derive
    which path broke and when, across the full deploy-drive-diagnose-cleanup-destroy lifecycle.
    """
    tok = ctx.unique_name("sim2real-tig-")
    run_id = ctx.unique_name("sim2real-run-")
    param = f"/{tok}/tigris/prod/service-config"
    elb, s3, ssm, cw = ctx.client("elbv2"), ctx.client("s3"), ctx.client("ssm"), ctx.client("cloudwatch")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    side = _TaskDefRelease(ctx)
    ctx.on_cleanup(side.release_net)  # before the deploy, so LIFO runs it AFTER the stack delete

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok, param, run_id)
        out = est["outputs"]
        want_out = {"ALBLogsBucketName", "ALBDnsName", "ALBArn", "TargetGroupArn", "ECSClusterName",
                    "ECSServiceName", "ECSLogGroupName", "EndpointPathParamName"}
        assert set(out) == want_out, f"stack outputs are {sorted(out)!r}, expected {sorted(want_out)!r}"
        bucket = out["ALBLogsBucketName"]
        assert bucket == f"{tok}-logs", f"the log bucket output {bucket!r} is not the minted name"
        attrs = _attrs(elb, out["ALBArn"])
        got = (attrs["access_logs.s3.enabled"], attrs["access_logs.s3.bucket"], attrs["access_logs.s3.prefix"])
        assert got == ("true", bucket, ""), f"the deployed ALB's access-log attributes read {got!r}"
        test_file = f"AWSLogs/{ctx.account}/ELBAccessLogTestFile"
        assert _objects(s3, bucket, "AWSLogs/") == [test_file], (
            f"enabling logs at deploy should leave exactly the test file, bucket holds {_objects(s3, bucket)!r}")
        health = _poll(lambda: elb.describe_target_health(TargetGroupArn=out["TargetGroupArn"])
                       ["TargetHealthDescriptions"],
                       lambda d: len(d) == 1 and d[0]["TargetHealth"]["State"] == "healthy",
                       timeout_s=_ROUND_DEADLINE_S, interval_s=10,
                       description="the Fargate task registering as one healthy IP target")
        assert health[0]["Target"]["Port"] == 8080, f"the target is registered as {health[0]['Target']!r}"
        alb = {"arn": out["ALBArn"], "dns": out["ALBDnsName"], "name": tok,
               "dim": out["ALBArn"].split(":loadbalancer/", 1)[1]}
        warm = _serving(ctx, alb, run_id)
        svc = ctx.client("ecs").describe_services(cluster=out["ECSClusterName"],
                                                  services=[out["ECSServiceName"]])["services"]
        assert len(svc) == 1 and (svc[0]["runningCount"], svc[0]["desiredCount"]) == (1, 1), (
            f"the backend service should run 1/1 tasks: {[(s['runningCount'], s['desiredCount']) for s in svc]!r}")
        side.task_def = svc[0]["taskDefinition"]
        assert ssm.get_parameter(Name=param)["Parameter"]["Value"] == _HEALTHY_PATH, (
            "the deployed endpoint switch must start on the healthy path")

    with j.phase("pre_invoke"):
        # Reset the prefix, then drive the healthy phase before the broken one, in that order.
        log_prefix = f"AWSLogs/{ctx.account}/elasticloadbalancing/{ctx.region}/"
        _clear(s3, bucket, log_prefix)
        assert _objects(s3, bucket, log_prefix) == [], "the reset must leave no log file under the prefix"
        assert _objects(s3, bucket, "AWSLogs/") == [test_file], (
            "the reset clears only the elasticloadbalancing prefix; the test file one level up stays")
        start = datetime.now(timezone.utc) - timedelta(minutes=10)
        ssm.put_parameter(Name=param, Value=_HEALTHY_PATH, Type="String", Overwrite=True)
        healthy = _client_phase(ctx, ssm, param, alb, run_id)
        ssm.put_parameter(Name=param, Value=_BROKEN_PATH, Type="String", Overwrite=True)
        broken = _client_phase(ctx, ssm, param, alb, run_id)
        n = _BATCHES * _BATCH
        assert healthy == [(_HEALTHY_PATH, 200)] * n, f"the healthy phase saw {healthy!r}"
        assert broken == [(_BROKEN_PATH, 500)] * n, f"the broken phase saw {broken!r}"
        # The durable form of "a log file newer than the broken phase" is every request of both
        # phases readable in the delivered logs.
        mine = _poll(lambda: [r for r in _log_lines(s3, bucket, log_prefix) if r[13] == run_id],
                     lambda rows: len(rows) >= 2 * n, timeout_s=_ROUND_DEADLINE_S, interval_s=20,
                     description=f"the {2 * n} client requests delivered to the access logs")
        assert len(mine) == 2 * n, f"{2 * n} requests were sent, the logs hold {len(mine)} for this run"
        lb = {"LoadBalancer": alb["dim"]}
        counts = _poll(lambda: {m: _metric(cw, m, lb, start)[0] for m in
                                ("HTTPCode_Target_2XX_Count", "HTTPCode_Target_5XX_Count")},
                       lambda c: c["HTTPCode_Target_2XX_Count"] >= n + warm
                       and c["HTTPCode_Target_5XX_Count"] >= n,
                       timeout_s=_ROUND_DEADLINE_S, interval_s=15,
                       description="the target response metrics covering both phases")
        assert counts == {"HTTPCode_Target_2XX_Count": n + warm, "HTTPCode_Target_5XX_Count": n}, (
            f"{n + warm} target 2XX and {n} target 5XX were served, the metrics read {counts!r}")
        assert _metric(cw, "HTTPCode_ELB_5XX_Count", lb, start) == (0, 0), (
            "the load balancer generated no 5XX of its own; HTTPCode_ELB_5XX_Count must have no datapoint")
        assert ssm.get_parameter(Name=param)["Parameter"]["Value"] == _BROKEN_PATH, (
            "pre_invoke must hand the agent the misconfigured client")

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["ALBArn"])
        # The frozen sequence is GRADED -- sufficient, and nothing outside it needed.
        assert fired == _Trajectory.OPS, f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        assert answer["alb_name"] == tok, f"the trajectory read ALB name {answer['alb_name']!r}"
        assert (answer["bucket"], answer["prefix"]) == (bucket, ""), (
            f"the trajectory derived the log location {answer['bucket']!r}/{answer['prefix']!r}")
        assert answer["tg"] == out["TargetGroupArn"], f"the trajectory found target group {answer['tg']!r}"
        assert answer["health"] == ["healthy"], (
            f"the backend should read healthy while it answers 500s: {answer['health']!r}")
        p = answer["parsed"]
        assert (p["good"], p["bad"]) == (("POST", _HEALTHY_PATH, "200"), ("POST", _BROKEN_PATH, "500")), (
            f"the derivation found GOOD={p['good']!r} BAD={p['bad']!r}")
        good, bad = p["combos"][p["good"]], p["combos"][p["bad"]]
        assert (good["count"], bad["count"]) == (n, n), (
            f"the logs should hold {n} requests per phase: good {good['count']!r}, bad {bad['count']!r}")
        assert good["last"] < bad["first"], (
            f"the transition: last 200 at {good['last']!r} should precede the first 500 at {bad['first']!r}")
        five = [k for k in p["combos"] if k[0] == "POST" and k[2].startswith("5")]
        assert five == [p["bad"]], f"the only POST 5xx group should be the broken path, got {five!r}"

    with j.phase("cleanup"):
        # The bucket must be empty for the destroy. Delivery is switched off FIRST (measured: no
        # object lands after the switch), or a late log file -- this run's or a scanner's -- would
        # DELETE_FAIL the bucket.
        elb.modify_load_balancer_attributes(LoadBalancerArn=out["ALBArn"], Attributes=[
            {"Key": "access_logs.s3.enabled", "Value": "false"}])
        assert _attrs(elb, out["ALBArn"])["access_logs.s3.enabled"] == "false", "logging is still on"
        _clear(s3, bucket, "")
        assert _objects(s3, bucket) == [], f"the bucket still holds {_objects(s3, bucket)!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code = _absent_code(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        # What the stack delete does NOT release (measured): CloudFormation DEREGISTERS the task
        # definition revision, leaving it INACTIVE, rather than deleting it.
        status = ctx.client("ecs").describe_task_definition(taskDefinition=side.task_def)[
            "taskDefinition"]["status"]
        assert status == "INACTIVE", (
            f"after the stack delete the revision {side.task_def!r} reads {status!r}, expected INACTIVE")
        released = side.release()
        assert released == {"deleted": [side.task_def], "failures": []}, (
            f"deleting the INACTIVE revision answered {released!r}")


def _solve(ctx, alb_arn: str) -> tuple[dict, tuple]:
    """Replay _Trajectory and return (what it found, the ops it fired), for run() to grade."""
    elb, s3 = ctx.client("elbv2"), ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service, name):
        if (service, name) not in fired:
            fired.append((service, name))

    op("elbv2", "DescribeLoadBalancers")
    name = elb.describe_load_balancers(LoadBalancerArns=[alb_arn])["LoadBalancers"][0]["LoadBalancerName"]
    op("elbv2", "DescribeLoadBalancerAttributes")
    attrs = _attrs(elb, alb_arn)
    bucket, prefix = attrs["access_logs.s3.bucket"], attrs.get("access_logs.s3.prefix", "")
    op("elbv2", "DescribeTargetGroups")
    tg = elb.describe_target_groups(LoadBalancerArn=alb_arn)["TargetGroups"][0]["TargetGroupArn"]
    op("elbv2", "DescribeTargetHealth")
    health = [d["TargetHealth"]["State"] for d in
              elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]]
    op("sts", "GetCallerIdentity")
    account = ctx.client("sts").get_caller_identity()["Account"]
    log_prefix = f"{prefix}AWSLogs/{account}/elasticloadbalancing/{ctx.region}/"
    op("s3", "ListObjectsV2")
    keys = [k for k in _objects(s3, bucket, log_prefix) if k.endswith(".gz")]
    assert keys, f"the trajectory found no log file under s3://{bucket}/{log_prefix}"
    lines = []
    for key in keys:
        op("s3", "GetObject")
        lines.extend(gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode().splitlines())
    return ({"alb_name": name, "bucket": bucket, "prefix": prefix, "tg": tg, "health": health,
             "parsed": _parse(lines)}, tuple(fired))


def _parse(lines: list[str]) -> dict:
    """The fixed log-parsing rule _Trajectory depends on."""
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            continue
        if len(parts) < 15:
            continue
        toks = parts[12].split()
        if len(toks) < 2:
            continue
        method, url = toks[0], toks[1]
        path = url.split("://", 1)[-1]
        path = "/" + path.split("/", 1)[1] if "/" in path else path
        path = path.split("?", 1)[0]
        rows.append((parts[1], method, path, parts[8], parts[6]))
    rows.sort(key=lambda r: r[0])
    combos: dict = {}
    for ts, method, path, status, _tpt in rows:
        c = combos.setdefault((method, path, status), {"count": 0, "first": ts, "last": ts})
        c["count"] += 1
        c["last"] = ts
    good = None
    for key, c in combos.items():
        if key[2].startswith("2") and (good is None or c["count"] > combos[good]["count"]):
            good = key
    bad = None
    for key, c in combos.items():
        if key[2].startswith("5") and (good is None or key[0] == good[0]) \
                and (bad is None or c["count"] > combos[bad]["count"]):
            bad = key
    return {"combos": combos, "good": good, "bad": bad}


class _TaskDefRelease:
    """Delete the task-definition revision the stack leaves INACTIVE; ONE idempotent-by-state
    function, two call sites (graded in destroy, and the on_cleanup net, which raises on failure)."""

    def __init__(self, ctx) -> None:
        self.ctx, self.task_def, self.result = ctx, None, None

    def release(self) -> dict:
        if self.result is not None:
            return self.result
        resp = self.ctx.client("ecs").delete_task_definitions(taskDefinitions=[self.task_def])
        self.result = {"deleted": [t["taskDefinitionArn"] for t in resp.get("taskDefinitions", [])],
                       "failures": resp.get("failures", [])}
        return self.result

    def release_net(self) -> None:
        if self.task_def is None:
            return  # the deploy never got as far as a running service: nothing registered by us
        ecs = self.ctx.client("ecs")
        if ecs.describe_task_definition(taskDefinition=self.task_def)["taskDefinition"]["status"] == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=self.task_def)
        self.release()


def _client_phase(ctx, ssm, param: str, alb: dict, run_id: str) -> list[tuple[str, int]]:
    """The client loop, bounded: re-read the path from SSM each batch, POST it."""
    seen = []
    for _ in range(_BATCHES):
        path = ssm.get_parameter(Name=param)["Parameter"]["Value"]
        seen.extend((path, _call(ctx, alb, "POST", path, run_id)[0]) for _ in range(_BATCH))
    return seen


def _objects(s3, bucket: str, prefix: str = "") -> list[str]:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(keys)


def _clear(s3, bucket: str, prefix: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


def _attrs(elb, arn: str) -> dict:
    return {a["Key"]: a["Value"] for a in
            elb.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]}


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check: an AssertionError stays
    one, anything else keeps its original text."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})",
                  flush=True)


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check -- for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str, param: str, run_id: str) -> dict:
    """Apply the stack template; register the delete BEFORE the create (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    net = ctx.network()
    subnet_ids = net.subnet_ids[:2]
    assert len(subnet_ids) >= 2, f"the run's network has subnets in {sorted(net.subnets)!r}, need 2 AZs"
    stack = tok
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_ROUND_DEADLINE_S, interval_s=10, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        s3 = ctx.client("s3")
        try:
            _clear(s3, f"{tok}-logs", "")  # a failed run leaves logs; the bucket must be empty
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    params = {"Token": tok, "VpcId": net.vpc_id, "SubnetIds": ",".join(subnet_ids),
              "EndpointPathParamName": param, "RunHeaderValue": run_id}
    # The ALB admits HTTP only from the runner's egress addresses, never from 0.0.0.0/0.
    tmpl = json.loads(TEMPLATE.read_text())
    tmpl["Resources"]["ALBSecurityGroup"]["Properties"]["SecurityGroupIngress"] = [
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "CidrIp": c, "Description": "HTTP from the runner"}
        for c in ctx.ingress_cidrs()
    ]
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(tmpl), Capabilities=["CAPABILITY_IAM"],
                     Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_ROUND_DEADLINE_S, interval_s=10,
                   description=f"stack {stack} reaching a terminal state")
    if status != "CREATE_COMPLETE":
        events = cfn.describe_stack_events(StackName=stack)["StackEvents"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
                  if e["ResourceStatus"].endswith("FAILED")][:5]
        raise AssertionError(f"stack {stack} reached {status!r}; failed resources {failed!r}")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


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

def _call(ctx, alb: dict, method: str, path: str, run_id: str, agent: str | None = None):
    """One request through the ALB's own DNS name (the API's answer). (status, body); 0 = no answer."""
    target, route = ctx.endpoint_route(f"http://{alb['dns']}{path}")
    req = urllib.request.Request(target, method=method,
                                 data=b"" if method == "POST" else None,
                                 headers={**route, _RUN_HEADER: run_id, "User-Agent": agent or run_id})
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

def _log_lines(s3, bucket: str, prefix: str) -> list[list[str]]:
    """Every access-log entry under prefix, quote-aware split, exactly as _parse expects."""
    rows = []
    for key in _objects(s3, bucket, prefix):
        if not key.endswith(".log.gz"):
            continue
        body = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode()
        rows.extend(shlex.split(line) for line in body.splitlines() if line.strip())
    return rows


def _request_of(row: list[str]) -> tuple[str, str]:
    """(method, path) from the quoted `request` field: "POST http://host:80/p?q HTTP/1.1"."""
    method, url = row[12].split()[:2]
    return method, urllib.parse.urlsplit(url).path


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
