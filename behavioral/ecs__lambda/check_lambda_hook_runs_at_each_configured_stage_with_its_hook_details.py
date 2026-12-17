"""lambda-hook-runs-at-each-configured-stage-with-its-hook-details."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-hook-runs-at-each-configured-stage-with-its-hook-details"
GROUP = "deployment-lifecycle-hooks"
SERVICES = ["ecs", "lambda"]

# AWS-published Amazon Linux 2023 image index, pinned by digest; desiredCount 0 never pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_STAGES = ["PRE_SCALE_UP", "POST_PRODUCTION_TRAFFIC_SHIFT"]

# A call that does not find its own stage in hookDetails stores it there and answers IN_PROGRESS;
# the call that finds it answers SUCCEEDED. Every call logs exactly what ECS handed it.
_HOOK_SOURCE = """
import json
import os


def handler(event, context):
    carried = event.get("hookDetails") or {}
    details = event.get("executionDetails") or {}
    print(json.dumps({
        "probe": os.environ["PROBE"],
        "stage": event.get("lifecycleStage"),
        "carried": carried,
        "service": details.get("serviceArn"),
        "revision": details.get("targetServiceRevisionArn"),
        "deployment": event.get("resourceArn"),
    }))
    if carried.get("resumedAt") == event.get("lifecycleStage"):
        return {"hookStatus": "SUCCEEDED"}
    return {"hookStatus": "IN_PROGRESS", "callBackDelay": 5,
            "hookDetails": {"resumedAt": event.get("lifecycleStage")}}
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


def _await(read, good, label: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if good(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} within {budget_s:.0f}s failed; last read {seen!r}")
        time.sleep(2)


def _archive() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    return data.getvalue()


def _discard_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _trusting_role(ctx, iam, principal: str, grant: dict) -> str:
    rname = ctx.unique_name("sim2real-xsvc-hkdet-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=rname, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=rname: _discard_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=rname, PolicyName="grant",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [grant]}))
    return arn


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until it is absent on three reads running; a late flush may recreate it."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        hits = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
                if g["logGroupName"] == name]
        if hits:
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} not gone after {budget_s:.0f}s")
            time.sleep(2)


def _calls(logs, group: str, probe: str) -> list:
    try:
        events = [e for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{probe}"') for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    calls = []
    for e in sorted(events, key=lambda ev: ev["timestamp"]):
        body = e["message"].strip()
        if body.startswith("{"):
            rec = json.loads(body)
            if rec.get("probe") == probe:
                calls.append(rec)
    return calls


def _stop_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[service],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 150})


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ECS invokes the caller's Lambda hook once per configured stage, in stage order, first with the
    configured hookDetails, then with the details its IN_PROGRESS answer returned, naming service and revision.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/lambda-lifecycle-hooks.html
    """
    ecs = ctx.client("ecs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-hkdet-")
    probe = ctx.unique_name("hkdet-")
    nonce = ctx.unique_name("n-")
    group = f"/aws/lambda/{fn_name}"
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    exec_role = _trusting_role(ctx, iam, "lambda.amazonaws.com", {
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                     f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"]})
    invoke_role = _trusting_role(ctx, iam, "ecs.amazonaws.com",
                                 {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})

    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn_name, Runtime="python3.13", Role=exec_role,
                                Handler="hook.handler", Code={"ZipFile": _archive()}, Timeout=30,
                                Environment={"Variables": {"PROBE": probe}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # The fresh execution role may not be assumable by Lambda for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    # IAM exposes no readiness signal for the new invoke role; a short pause precedes first use.
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    net = ctx.network()
    cluster = ctx.unique_name("sim2real-xsvc-hkdetc-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-hkdettd-"), requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "300"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    service = ctx.unique_name("hkdetsvc-")
    service_arn = ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td_arn, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={
            "strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0,
            "lifecycleHooks": [{"hookTargetArn": fn_arn, "roleArn": invoke_role, "lifecycleStages": _STAGES,
                                "hookDetails": {"nonce": nonce}}],
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )["service"]["serviceArn"]
    ctx.on_cleanup(lambda: _stop_service(ecs, cluster, service))

    deployment_arn = _await(
        lambda: ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"],
        lambda deps: len(deps) == 1, "listing the first deployment", 90)[0]["serviceDeploymentArn"]

    def _deployment() -> dict:
        return ecs.describe_service_deployments(serviceDeploymentArns=[deployment_arn])["serviceDeployments"][0]

    done = _await(_deployment, lambda d: d["status"] == "SUCCESSFUL", "the deployment succeeding", 300)
    revision = done["targetServiceRevision"]["arn"]

    calls = _await(lambda: _calls(logs, group, probe), lambda c: len(c) >= 4,
                   "four hook invocations (two per stage)", 120)
    by_stage = {s: [c for c in calls if c["stage"] == s] for s in _STAGES}
    assert sorted(c["stage"] for c in calls) == sorted(_STAGES * 2), (
        f"hook ran at stages {[c['stage'] for c in calls]!r}, expected each of {_STAGES!r} twice"
    )
    assert calls[0]["carried"] == {"nonce": nonce}, (
        f"the hook's first call carried hookDetails {calls[0]['carried']!r}, expected the configured {{'nonce': ...}}"
    )
    for stage in _STAGES:
        resumed = by_stage[stage][1]["carried"]
        assert resumed.get("resumedAt") == stage, (
            f"the second call at {stage} carried hookDetails {resumed!r}, expected resumedAt={stage!r} "
            f"returned by the IN_PROGRESS answer at that stage"
        )
    first_at = [calls.index(by_stage[s][0]) for s in _STAGES]
    assert first_at == sorted(first_at), f"stages ran out of order: first calls at positions {first_at!r}"
    assert {c["service"] for c in calls} == {service_arn}, (
        f"payload serviceArn differed from the created service in {sum(c['service'] != service_arn for c in calls)} call(s)"
    )
    assert {c["revision"] for c in calls} == {revision}, (
        f"payload targetServiceRevisionArn differed from the deployment's target revision in "
        f"{sum(c['revision'] != revision for c in calls)} call(s)"
    )
    assert {c["deployment"] for c in calls} == {deployment_arn}, (
        f"payload resourceArn differed from the listed deployment in "
        f"{sum(c['deployment'] != deployment_arn for c in calls)} call(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
