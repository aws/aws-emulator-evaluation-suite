"""fargate-task-role-without-ssm-get-parameter-is-denied-the-latency-flag."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "fargate-task-role-without-ssm-get-parameter-is-denied-the-latency-flag"
GROUP = "permission-chain"
SERVICES = ["cloudwatch", "ecs", "ssm"]

#: A Fargate task needs ~1 min to reach RUNNING and a policy edit up to a few minutes to apply to a
#: running task's credentials; ceilings to FAIL at, never asserted latencies.
_TASK_DEADLINE_S = 420
_IMAGE = "public.ecr.aws/aws-cli/aws-cli:latest"

# The publisher: read the flag with the TASK ROLE's credentials on every frame. A read publishes
# FlagReads{Result=ok} and the dependency latency the flag implies; a refused read publishes
# FlagReads{Result=denied} and nothing else. The refusal text goes to the container log.
_SCRIPT = r'''set -u
put() { aws cloudwatch put-metric-data --namespace "$NS" --metric-data "$1" || echo "put failed"; }
while true; do
  if MODE=$(aws ssm get-parameter --name "$FLAG" --query Parameter.Value --output text 2>/tmp/err); then
    if [ "$MODE" = degraded ]; then Q=$((18000 + RANDOM % 2000)); else Q=$((2000 + RANDOM % 2500)); fi
    put "[{\"MetricName\":\"FlagReads\",\"Dimensions\":[{\"Name\":\"Result\",\"Value\":\"ok\"}],\"Value\":1,\"Unit\":\"Count\"},{\"MetricName\":\"APILatency\",\"Dimensions\":[{\"Name\":\"Service\",\"Value\":\"Quartz\"},{\"Name\":\"Operation\",\"Value\":\"ReportPerson\"}],\"Value\":$Q,\"Unit\":\"Milliseconds\"}]"
    echo "flag=$MODE latency=${Q}ms"
  else
    put "[{\"MetricName\":\"FlagReads\",\"Dimensions\":[{\"Name\":\"Result\",\"Value\":\"denied\"}],\"Value\":1,\"Unit\":\"Count\"}]"
    echo "flag read refused: $(head -c 300 /tmp/err)"
  fi
  sleep 2
done
'''


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
@tags("axis:rejection", "concern:e2e", "concern:metrics", "concern:negative-classes",
      "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A Fargate task whose role lacks ssm:GetParameter cannot read the latency flag and so never
    publishes FlagReads{ok} or a dependency latency; granting the one missing statement to the
    SAME running task makes it start reading and publishing, closing the loop against a typo.
    """
    ecs, iam, ssm = ctx.client("ecs"), ctx.client("iam"), ctx.client("ssm")
    tok = ctx.unique_name("sim2real-flint-")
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
    exec_role = _role(ctx, f"{tok}-exec", trust,
                      managed="arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy")
    allowed = _role(ctx, f"{tok}-allowed", trust, inline=[publish, read])
    denied = _role(ctx, f"{tok}-denied", trust, inline=[publish])

    logs = ctx.client("logs")
    group = f"{tok}-logs"
    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(lambda: ctx.client("logs").delete_log_group(logGroupName=group))
    cluster = ecs.create_cluster(
        clusterName=tok, tags=[{"key": "sim2real:managed", "value": "true"}])["cluster"]["clusterName"]
    ctx.on_cleanup(_cluster_teardown(ctx, cluster))

    ns = {"allowed": f"{tok}/allowed", "denied": f"{tok}/denied"}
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
                                {"name": "AWS_DEFAULT_REGION", "value": ctx.region}],
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-group": group, "awslogs-region": ctx.region,
                    "awslogs-stream-prefix": which}}}])["taskDefinition"]["taskDefinitionArn"]

    subnet = ctx.network().subnet_ids[0]
    for which in ("allowed", "denied"):
        _run_task(ctx, cluster, arns[which], subnet)

    cw = ctx.client("cloudwatch")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)

    def total(which, metric, dims):
        pts = cw.get_metric_statistics(
            Namespace=ns[which], MetricName=metric, Dimensions=dims, StartTime=since,
            EndTime=datetime.now(timezone.utc) + timedelta(minutes=1), Period=60,
            Statistics=["SampleCount", "Minimum"])["Datapoints"]
        return (sum(p["SampleCount"] for p in pts), min((p["Minimum"] for p in pts), default=None))

    ok_dims, no_dims = [{"Name": "Result", "Value": "ok"}], [{"Name": "Result", "Value": "denied"}]
    dep = [{"Name": "Service", "Value": "Quartz"}, {"Name": "Operation", "Value": "ReportPerson"}]
    # The differential barrier: BOTH tasks must have run and published before any absence is read.
    _poll(lambda: (total("allowed", "FlagReads", ok_dims)[0], total("denied", "FlagReads", no_dims)[0]),
          lambda r: r[0] >= 3 and r[1] >= 3, timeout_s=_TASK_DEADLINE_S, interval_s=10,
          description="the control reading the flag and the denied task reporting refusals")
    n_lat, min_lat = total("allowed", "APILatency", dep)
    assert n_lat >= 3 and min_lat >= 18000, (
        f"the control read the degraded flag, so it should publish degraded latency; got "
        f"{n_lat} samples with minimum {min_lat!r}"
    )
    assert total("denied", "FlagReads", ok_dims)[0] == 0, (
        f"the denied role read the flag: FlagReads{{ok}} = {total('denied', 'FlagReads', ok_dims)!r}"
    )
    assert total("denied", "APILatency", dep)[0] == 0, (
        f"the denied task published latency without reading the flag: "
        f"{total('denied', 'APILatency', dep)!r}"
    )

    # Repair exactly the one missing statement; the SAME running task must start reading the flag.
    iam.put_role_policy(RoleName=denied["name"], PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": [publish, read]}))
    repaired = _poll(lambda: total("denied", "FlagReads", ok_dims)[0], lambda n: n >= 1,
                     timeout_s=_TASK_DEADLINE_S, interval_s=10,
                     description="the repaired role reading the flag")
    assert repaired >= 1, f"after the grant the task still cannot read the flag: {repaired!r}"
    n_lat, min_lat = _poll(lambda: total("denied", "APILatency", dep), lambda r: r[0] >= 1,
                           timeout_s=120, interval_s=10,
                           description="the repaired task publishing latency")
    assert min_lat >= 18000, f"the repaired task should publish degraded latency, minimum {min_lat!r}"


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _role(ctx, name: str, trust: str, *, managed: str | None = None, inline=None) -> dict:
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name[:64], AssumeRolePolicyDocument=trust,
                          Description="sim2real flint task role",
                          Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]

    def _delete():
        for p in iam.list_role_policies(RoleName=name[:64])["PolicyNames"]:
            iam.delete_role_policy(RoleName=name[:64], PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name[:64])["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name[:64], PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name[:64])

    ctx.on_cleanup(_delete)
    if managed:
        iam.attach_role_policy(RoleName=name[:64], PolicyArn=managed)
    if inline:
        iam.put_role_policy(RoleName=name[:64], PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    return {"name": name[:64], "arn": arn}


def _run_task(ctx, cluster: str, task_definition: str, subnet: str) -> str:
    """RunTask with a BOUNDED retry for the one documented propagation refusal: a fresh task role
    is not yet assumable by ECS (ClientException 'unable to assume the role')."""
    from botocore.exceptions import ClientError

    ecs = ctx.client("ecs")
    deadline = time.monotonic() + 180
    while True:
        try:
            resp = ecs.run_task(
                cluster=cluster, taskDefinition=task_definition, launchType="FARGATE", count=1,
                networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet],
                                                              "assignPublicIp": "ENABLED"}})
        except ClientError as exc:
            if "unable to assume" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(5)
            continue
        assert resp["failures"] == [] and len(resp["tasks"]) == 1, f"RunTask answered {resp!r}"
        return resp["tasks"][0]["taskArn"]


def _cluster_teardown(ctx, cluster: str):
    """Stop every task, wait for STOPPED (bounded, raising past it), then delete the cluster."""
    def _go():
        ecs = ctx.client("ecs")
        arns = []
        for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster):
            arns.extend(page.get("taskArns", []))
        for arn in arns:
            ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup")
        deadline = time.monotonic() + 240
        while arns:
            live = [t["taskArn"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
                    if t["lastStatus"] != "STOPPED"]
            if not live:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"tasks {live!r} in cluster {cluster} never reached STOPPED")
            time.sleep(5)
        ecs.delete_cluster(cluster=cluster)
    return _go


def _deregister_family(ctx, family: str):
    def _go():
        ecs = ctx.client("ecs")
        arns = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
        for arn in arns:
            ecs.deregister_task_definition(taskDefinition=arn)
        if arns:
            resp = ecs.delete_task_definitions(taskDefinitions=arns)
            if resp.get("failures"):
                raise RuntimeError(f"delete_task_definitions {family}: {resp['failures']!r}")
    return _go


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
