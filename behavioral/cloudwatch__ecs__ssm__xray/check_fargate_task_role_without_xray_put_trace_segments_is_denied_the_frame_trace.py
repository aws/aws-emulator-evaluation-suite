"""fargate-task-role-without-xray-put-trace-segments-is-denied-the-frame-trace."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "fargate-task-role-without-xray-put-trace-segments-is-denied-the-frame-trace"
GROUP = "permission-chain"
SERVICES = ["cloudwatch", "ecs", "ssm", "xray"]

#: A Fargate task needs ~1 min to reach RUNNING and a policy edit up to a few minutes to apply to a
#: running task's credentials; ceilings to FAIL at, never asserted latencies.
_TASK_DEADLINE_S = 420
_IMAGE = "public.ecr.aws/aws-cli/aws-cli:2.36.44"

# The publisher: read the latency flag with the TASK ROLE's credentials on every frame, then trace
# the frame to X-Ray under $SVC. An accepted trace publishes TraceWrites{Result=ok}; a refused one
# TraceWrites{Result=denied}. The refusal text goes to the container log.
_SCRIPT = r'''set -u
put() { aws cloudwatch put-metric-data --namespace "$NS" --metric-data "$1" || echo "put failed"; }
hexid() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
secs() { printf '%d.%03d' $(($1 / 1000)) $(($1 % 1000)); }
while true; do
  MODE=$(aws ssm get-parameter --name "$FLAG" --query Parameter.Value --output text 2>/dev/null) || MODE=degraded
  if [ "$MODE" = degraded ]; then Q=$((18000 + RANDOM % 2000)); else Q=$((2000 + RANDOM % 2500)); fi
  END=$(date +%s%3N); START=$((END - 1600 - Q)); MID=$((START + 1600))
  TID="1-$(printf %08x $((START / 1000)))-$(hexid 12)"
  DOC="{\"name\":\"$SVC\",\"id\":\"$(hexid 8)\",\"trace_id\":\"$TID\",\"start_time\":$(secs $START),\"end_time\":$(secs $END),\"subsegments\":[{\"name\":\"InternalPipeline\",\"id\":\"$(hexid 8)\",\"start_time\":$(secs $START),\"end_time\":$(secs $MID)},{\"name\":\"QuartzAPI\",\"id\":\"$(hexid 8)\",\"start_time\":$(secs $MID),\"end_time\":$(secs $END)}]}"
  if aws xray put-trace-segments --trace-segment-documents "$DOC" --output text >/dev/null 2>/tmp/err; then
    put "[{\"MetricName\":\"TraceWrites\",\"Dimensions\":[{\"Name\":\"Result\",\"Value\":\"ok\"}],\"Value\":1,\"Unit\":\"Count\"}]"
    echo "traced $TID mode=$MODE latency=${Q}ms"
  else
    put "[{\"MetricName\":\"TraceWrites\",\"Dimensions\":[{\"Name\":\"Result\",\"Value\":\"denied\"}],\"Value\":1,\"Unit\":\"Count\"}]"
    echo "trace refused: $(head -c 300 /tmp/err)"
  fi
  sleep 2
done
'''


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
@tags("axis:rejection", "concern:e2e", "concern:metrics", "concern:negative-classes",
      "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A Fargate task whose role lacks xray:PutTraceSegments publishes TraceWrites{denied} and
    leaves no X-Ray trace, while a granted control's traces are indexed; granting it repairs that.
    """
    ecs, iam, ssm, xr = ctx.client("ecs"), ctx.client("iam"), ctx.client("ssm"), ctx.client("xray")
    tok = ctx.unique_name("sim2real-flintx-")
    flag = f"/{tok}/flint/prod/quartz-latency-mode"
    flag_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{flag}"
    if ctx.region.startswith("cn-"):
        flag_arn = flag_arn.replace("arn:aws:", "arn:aws-cn:", 1)
    ssm.put_parameter(Name=flag, Value="degraded", Type="String")
    ctx.on_cleanup(lambda: ctx.client("ssm").delete_parameter(Name=flag))

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                        "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                        "Action": "sts:AssumeRole"}]})
    publish = {"Effect": "Allow", "Action": ["cloudwatch:PutMetricData"], "Resource": "*"}
    read = {"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": [flag_arn]}
    trace = {"Effect": "Allow", "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords"],
             "Resource": "*"}
    exec_role = _role(ctx, f"{tok}-exec", trust,
                      managed="arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy")
    allowed = _role(ctx, f"{tok}-allowed", trust, inline=[publish, read, trace])
    denied = _role(ctx, f"{tok}-denied", trust, inline=[publish, read])

    logs = ctx.client("logs")
    group = f"{tok}-logs"
    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(lambda: ctx.client("logs").delete_log_group(logGroupName=group))
    cluster = ecs.create_cluster(
        clusterName=tok, tags=[{"key": "sim2real:managed", "value": "true"}])["cluster"]["clusterName"]
    ctx.on_cleanup(_cluster_teardown(ctx, cluster))

    ns = {"allowed": f"{tok}/allowed", "denied": f"{tok}/denied"}
    svc = {"allowed": f"{tok}-allowed-FlintMotionDetection", "denied": f"{tok}-denied-FlintMotionDetection"}
    arns = {}
    for which, role in (("allowed", allowed), ("denied", denied)):
        family = f"{tok}-{which}"
        ctx.on_cleanup(_deregister_family(ctx, family))
        arns[which] = ecs.register_task_definition(
            family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256",
            memory="512", executionRoleArn=exec_role["arn"], taskRoleArn=role["arn"],
            containerDefinitions=[{
                "name": "HLSProcess", "image": _IMAGE, "essential": True,
                "entryPoint": ["bash", "-c"], "command": [_SCRIPT],
                "environment": [{"name": "NS", "value": ns[which]}, {"name": "FLAG", "value": flag},
                                {"name": "SVC", "value": svc[which]},
                                {"name": "AWS_DEFAULT_REGION", "value": ctx.region}],
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-group": group, "awslogs-region": ctx.region,
                    "awslogs-stream-prefix": which}}}])["taskDefinition"]["taskDefinitionArn"]

    subnet = _default_subnet(ctx)
    for which in ("allowed", "denied"):
        _run_task(ctx, cluster, arns[which], subnet)

    cw = ctx.client("cloudwatch")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)

    def writes(which, result):
        pts = cw.get_metric_statistics(
            Namespace=ns[which], MetricName="TraceWrites",
            Dimensions=[{"Name": "Result", "Value": result}], StartTime=since,
            EndTime=datetime.now(timezone.utc) + timedelta(minutes=1), Period=60,
            Statistics=["SampleCount"])["Datapoints"]
        return int(sum(p["SampleCount"] for p in pts))

    def traced(which):
        now = datetime.now(timezone.utc)
        kw = {"StartTime": since - timedelta(minutes=5), "EndTime": now + timedelta(minutes=1),
              "FilterExpression": f'service("{svc[which]}")'}
        out = []
        while True:
            page = xr.get_trace_summaries(**kw)
            out.extend(page.get("TraceSummaries", []))
            if not page.get("NextToken"):
                return out
            kw["NextToken"] = page["NextToken"]

    # The differential barrier: BOTH tasks must have run and published, and the control's traces
    # must be INDEXED, before any absence is read.
    _poll(lambda: (writes("allowed", "ok"), writes("denied", "denied"), len(traced("allowed"))),
          lambda r: r[0] >= 3 and r[1] >= 3 and r[2] >= 3, timeout_s=_TASK_DEADLINE_S, interval_s=2,
          ctx=ctx, description="the control tracing its frames and the denied task reporting refusals")
    ctrl = traced("allowed")
    paths = {[e["Name"] for e in t["ResponseTimeRootCauses"][0]["Services"][0]["EntityPath"]][-1]
             for t in ctrl if t.get("ResponseTimeRootCauses")}
    assert paths == {"QuartzAPI"}, (
        f"the control's degraded frames should all root-cause to QuartzAPI, got {paths!r}"
    )
    assert writes("denied", "ok") == 0, (
        f"the denied role wrote a trace: TraceWrites{{ok}} = {writes('denied', 'ok')!r}"
    )
    leaked = traced("denied")
    assert leaked == [], (
        f"X-Ray holds {len(leaked)} trace(s) for the denied task's service: {[t['Id'] for t in leaked]!r}"
    )

    # Repair exactly the one missing statement; the SAME running task's frames must start to land,
    # or a typo in the service name would also pass the absence above.
    iam.put_role_policy(RoleName=denied["name"], PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": [publish, read, trace]}))
    # The trace index and the TraceWrites{ok} metric become visible independently; wait for both.
    repaired, ok = _poll(lambda: (len(traced("denied")), writes("denied", "ok")),
                         lambda r: r[0] >= 1 and r[1] >= 1, timeout_s=_TASK_DEADLINE_S,
                         interval_s=2, ctx=ctx, description="the repaired role's frames reaching X-Ray")
    assert repaired >= 1 and ok >= 1, (
        f"after the grant the task's traces should land: {repaired} indexed, TraceWrites{{ok}} = {ok!r}"
    )


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition", ctx=None):
    if ctx is not None:
        timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _role(ctx, name: str, trust: str, *, managed: str | None = None, inline=None) -> dict:
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name[:64], AssumeRolePolicyDocument=trust,
                          Description="sim2real flint task role",
                          Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]

    def _delete():
        try:
            for p in iam.list_role_policies(RoleName=name[:64])["PolicyNames"]:
                iam.delete_role_policy(RoleName=name[:64], PolicyName=p)
            for p in iam.list_attached_role_policies(RoleName=name[:64])["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name[:64], PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=name[:64])
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("NoSuchEntity",):
                raise RuntimeError(f"iam role {name[:64]}: {exc}") from exc

    ctx.on_cleanup(_delete)
    if managed:
        iam.attach_role_policy(RoleName=name[:64], PolicyArn=managed)
    if inline:
        iam.put_role_policy(RoleName=name[:64], PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    return {"name": name[:64], "arn": arn}


def _default_subnet(ctx) -> str:
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert vpcs, "the account has no shared network VPC -- a prerequisite of this check"
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpcs[0]["VpcId"]]},
        {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"]
    assert subnets, f"shared network {vpcs[0]['VpcId']!r} has no network subnets"
    return sorted(s["SubnetId"] for s in subnets)[0]


def _run_task(ctx, cluster: str, task_definition: str, subnet: str) -> str:
    """RunTask with a BOUNDED retry for the one documented propagation refusal: a fresh task role
    is not yet assumable by ECS (ClientException 'unable to assume the role')."""
    from botocore.exceptions import ClientError

    ecs = ctx.client("ecs")
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        try:
            resp = ecs.run_task(
                cluster=cluster, taskDefinition=task_definition, launchType="FARGATE", count=1,
                networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet],
                                                              "assignPublicIp": "ENABLED"}})
        except ClientError as exc:
            if "unable to assume" not in str(exc) or time.monotonic() >= deadline:
                if "unable to assume" in str(exc) and _budget_spent(ctx):
                    raise TimeoutError("RunTask assuming the fresh task role: the run budget ended first; "
                                       "not graded") from exc
                raise
            time.sleep(2)
            continue
        assert resp["failures"] == [] and len(resp["tasks"]) == 1, f"RunTask answered {resp!r}"
        return resp["tasks"][0]["taskArn"]


def _cluster_teardown(ctx, cluster: str):
    """Stop every task, wait for STOPPED (bounded), then delete the cluster; raise on failure."""
    def _go():
        ecs = ctx.client("ecs")
        try:
            arns = []
            for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster):
                arns.extend(page.get("taskArns", []))
            for arn in arns:
                ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup")
            deadline = time.monotonic() + 240
            while arns:
                live = [t for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
                        if t["lastStatus"] != "STOPPED"]
                if not live or time.monotonic() >= deadline:
                    break
                time.sleep(5)
            ecs.delete_cluster(cluster=cluster)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("ClusterNotFoundException", "ServiceNotFoundException"):
                raise RuntimeError(f"ecs cluster {cluster}: {exc}") from exc
    return _go


def _deregister_family(ctx, family: str):
    def _go():
        ecs = ctx.client("ecs")
        try:
            arns = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
            for arn in arns:
                ecs.deregister_task_definition(taskDefinition=arn)
            if arns:
                ecs.delete_task_definitions(taskDefinitions=arns)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"task definition family {family}: {exc}") from exc
    return _go


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
