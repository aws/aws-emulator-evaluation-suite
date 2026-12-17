"""canary-deployment-invokes-production-traffic-shift-hook-at-each-step."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-deployment-invokes-production-traffic-shift-hook-at-each-step"
GROUP = "deployment-lifecycle-hooks"
SERVICES = ["ecs", "lambda"]

# AWS-published Amazon Linux 2023 image index, pinned by digest; desiredCount 0 never pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_CANARY_PERCENT = 20.0

# Each invocation logs the stage and the production weight ECS reports for the target revision.
_HOOK_SOURCE = """
import json
import os


def handler(event, context):
    details = event.get("executionDetails") or {}
    target = details.get("targetServiceRevisionArn")
    weights = details.get("productionTrafficWeights") or {}
    print(json.dumps({
        "probe": os.environ["PROBE"],
        "stage": event.get("lifecycleStage"),
        "deployment": event.get("resourceArn"),
        "target_weight": weights.get(target),
        "total_weight": sum(weights.values()),
        "revisions": len(weights),
    }))
    return {"hookStatus": "SUCCEEDED"}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, satisfied, label: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if satisfied(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _bundle() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    return raw.getvalue()


def _purge_role(iam, role: str) -> None:
    for pname in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pname)
    iam.delete_role(RoleName=role)


def _service_role(ctx, iam, principal: str, statement: dict) -> str:
    role = ctx.unique_name("sim2real-xsvc-canary-")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _purge_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return arn


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three successive reads miss it; a late log flush can recreate it."""
    deadline = time.monotonic() + budget_s
    gone = 0
    while gone < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            gone = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            gone += 1
        if gone < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} reappeared for {budget_s:.0f}s")
            time.sleep(2)


def _hook_log(logs, group: str, probe: str) -> list:
    try:
        events = [e for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{probe}"') for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    rows = []
    for e in sorted(events, key=lambda ev: ev["timestamp"]):
        text = e["message"].strip()
        if text.startswith("{"):
            row = json.loads(text)
            if row.get("probe") == probe:
                rows.append(row)
    return rows


def _end_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[service],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 150})


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CANARY deployment invokes its PRODUCTION_TRAFFIC_SHIFT Lambda hook once per traffic-shift step,
    the target revision holding the canary share of production weight and then all of it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/lambda-lifecycle-hooks.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html
    """
    ecs = ctx.client("ecs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-canary-")
    probe = ctx.unique_name("canary-")
    group = f"/aws/lambda/{fn_name}"
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    run_role = _service_role(ctx, iam, "lambda.amazonaws.com", {
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                     f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"]})
    call_role = _service_role(ctx, iam, "ecs.amazonaws.com",
                              {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})

    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn_name, Runtime="python3.13", Role=run_role,
                                Handler="hook.handler", Code={"ZipFile": _bundle()}, Timeout=30,
                                Environment={"Variables": {"PROBE": probe}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # Lambda refuses an execution role it cannot assume yet, right after the role is made.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    # IAM exposes no readiness signal for the new invoke role; a short pause precedes first use.
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    net = ctx.network()
    cluster = ctx.unique_name("sim2real-xsvc-canc-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-cantd-"), requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "300"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    service = ctx.unique_name("canarysvc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td_arn, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={
            "strategy": "CANARY",
            "bakeTimeInMinutes": 0,
            "canaryConfiguration": {"canaryPercent": _CANARY_PERCENT, "canaryBakeTimeInMinutes": 0},
            "lifecycleHooks": [{"targetType": "AWS_LAMBDA", "hookTargetArn": fn_arn, "roleArn": call_role,
                                "lifecycleStages": ["PRODUCTION_TRAFFIC_SHIFT"]}],
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _end_service(ecs, cluster, service))

    def _deployments() -> list:
        return ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]

    def _status(arn: str) -> str:
        return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]["status"]

    first = _poll(_deployments, lambda d: len(d) == 1, "the first deployment listed", 90)[0]["serviceDeploymentArn"]
    _poll(lambda: _status(first), lambda s: s == "SUCCESSFUL", "the first deployment to succeed", 300)

    # A second deployment has a blue revision to shift production traffic away from.
    ecs.update_service(cluster=cluster, service=service, forceNewDeployment=True)
    second = _poll(lambda: [d for d in _deployments() if d["serviceDeploymentArn"] != first],
                   lambda d: len(d) == 1, "the second deployment listed", 90)[0]["serviceDeploymentArn"]
    _poll(lambda: _status(second), lambda s: s == "SUCCESSFUL", "the canary deployment to succeed", 400)

    steps = _poll(lambda: [r for r in _hook_log(logs, group, probe) if r["deployment"] == second],
                  lambda rows: len(rows) >= 2, "two hook invocations for the canary deployment", 120)
    assert {r["stage"] for r in steps} == {"PRODUCTION_TRAFFIC_SHIFT"}, (
        f"hook stages {sorted({r['stage'] for r in steps})!r}, expected only PRODUCTION_TRAFFIC_SHIFT"
    )
    summary = [(r["stage"], r["target_weight"], r["total_weight"], r["revisions"]) for r in steps]
    assert len(steps) == 2, f"the canary deployment invoked the hook {len(steps)} times, expected 2: {summary!r}"
    assert [r["revisions"] for r in steps] == [2, 2], (
        f"each traffic-shift step should weigh the blue and green revisions; got {summary!r}"
    )
    # The target's share of the weights, unit-free: the canary step, then the full shift.
    shares = sorted(round(r["target_weight"] / r["total_weight"], 3) for r in steps)
    assert shares == [round(_CANARY_PERCENT / 100, 3), 1.0], (
        f"target revision shares across the hook's invocations were {shares!r}, expected "
        f"{[round(_CANARY_PERCENT / 100, 3), 1.0]!r}; invocations {summary!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
