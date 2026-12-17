"""lambda-hook-in-progress-holds-deployment-until-function-succeeds."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-hook-in-progress-holds-deployment-until-function-succeeds"
GROUP = "deployment-lifecycle-hooks"
SERVICES = ["ecs", "lambda"]

# AWS-published Amazon Linux 2023 image index, pinned by digest; desiredCount 0 never pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)

# The hook answers IN_PROGRESS until its GATE variable reads "open", counting its own
# invocations through the hookDetails ECS hands back on each call.
_HOOK_SOURCE = """
import json
import os


def handler(event, context):
    carried = event.get("hookDetails") or {}
    calls = int(carried.get("calls", 0)) + 1
    print(json.dumps({
        "probe": os.environ["PROBE"],
        "stage": event.get("lifecycleStage"),
        "calls": calls,
        "deployment": event.get("resourceArn"),
        "service": (event.get("executionDetails") or {}).get("serviceArn"),
        "gate": os.environ.get("GATE"),
    }))
    if os.environ.get("GATE") == "open":
        return {"hookStatus": "SUCCEEDED"}
    return {"hookStatus": "IN_PROGRESS", "callBackDelay": 5, "hookDetails": {"calls": calls}}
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


def _wait_for(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, name: str, principal: str, statements: list) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _create_function(lam, name: str, role_arn: str, probe: str) -> str:
    """Create the hook function, retrying while its new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="hook.handler",
                Code={"ZipFile": _zip_source(_HOOK_SOURCE)},
                Timeout=30,
                Environment={"Variables": {"PROBE": probe, "GATE": "closed"}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _invocations(logs, group: str, probe: str) -> list:
    """The hook's own log lines for this probe, as parsed records."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{probe}"'
        )
        events = [e for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    found = []
    for e in events:
        text = e["message"].strip()
        if text.startswith("{"):
            record = json.loads(text)
            if record.get("probe") == probe:
                found.append(record)
    return found


def _delete_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda hook answering IN_PROGRESS is re-invoked and holds the deployment IN_PROGRESS, its
    hook detail naming the function ARN; once the function answers SUCCEEDED the deployment completes.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/lambda-lifecycle-hooks.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html
    """
    ecs = ctx.client("ecs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-hook-")
    probe = ctx.unique_name("probe-")
    group = f"/aws/lambda/{fn_name}"
    fn_arn_expected = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    exec_role = _make_role(
        ctx, iam, ctx.unique_name("sim2real-xsvc-hookexec-"), "lambda.amazonaws.com",
        [{"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
          "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                       f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"]}],
    )
    hook_role = _make_role(
        ctx, iam, ctx.unique_name("sim2real-xsvc-hookinv-"), "ecs.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_expected}],
    )

    fn_arn = _create_function(lam, fn_name, exec_role, probe)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    assert fn_arn == fn_arn_expected, f"function ARN {fn_arn!r} is not the documented form for {fn_name!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    # IAM exposes no readiness signal for the new hook role; a short pause precedes first use.
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    net = ctx.network()
    cluster = ctx.unique_name("sim2real-xsvc-hookc-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-hooktd-"),
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "300"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    service = ctx.unique_name("hooksvc-")
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=td_arn,
        desiredCount=0,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={
            "strategy": "BLUE_GREEN",
            "bakeTimeInMinutes": 0,
            "lifecycleHooks": [{
                "hookTargetArn": fn_arn,
                "roleArn": hook_role,
                "lifecycleStages": ["PRE_SCALE_UP"],
            }],
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, service))

    deployment_arn = _wait_for(
        lambda: ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"],
        lambda deps: len(deps) == 1,
        "the service's first deployment to list",
        90,
    )[0]["serviceDeploymentArn"]

    def _deployment() -> dict:
        found = ecs.describe_service_deployments(serviceDeploymentArns=[deployment_arn])
        assert found["failures"] == [], f"describe of own deployment failed: {found['failures']!r}"
        return found["serviceDeployments"][0]

    # While the gate is closed, the hook keeps answering IN_PROGRESS and ECS keeps calling it.
    held = _wait_for(
        lambda: _invocations(logs, group, probe),
        lambda recs: max((r["calls"] for r in recs), default=0) >= 2,
        "a re-invocation of the IN_PROGRESS hook carrying its hookDetails",
        240,
    )
    stages = sorted({r["stage"] for r in held})
    assert stages == ["PRE_SCALE_UP"], f"hook invoked at stages {stages!r}, expected only PRE_SCALE_UP"
    assert {r["deployment"] for r in held} == {deployment_arn}, (
        f"hook events named {len({r['deployment'] for r in held})} deployment(s), expected only the one listed"
    )

    during = _deployment()
    assert during["status"] == "IN_PROGRESS", (
        f"deployment status {during['status']!r} while the hook answers IN_PROGRESS, expected 'IN_PROGRESS'"
    )
    assert during.get("lifecycleStage") == "PRE_SCALE_UP", (
        f"deployment lifecycleStage {during.get('lifecycleStage')!r}, expected 'PRE_SCALE_UP'"
    )
    hooks = during.get("lifecycleHookDetails", [])
    lambda_hooks = [h for h in hooks if h.get("targetType") == "AWS_LAMBDA"]
    assert len(lambda_hooks) == 1, f"expected one AWS_LAMBDA hook detail, got {hooks!r}"
    assert lambda_hooks[0].get("targetArn") == fn_arn, (
        f"hook detail targetArn {lambda_hooks[0].get('targetArn')!r} is not the hook function's ARN"
    )
    assert lambda_hooks[0].get("status") == "IN_PROGRESS", (
        f"hook detail status {lambda_hooks[0].get('status')!r}, expected 'IN_PROGRESS'"
    )

    lam.update_function_configuration(
        FunctionName=fn_name, Environment={"Variables": {"PROBE": probe, "GATE": "open"}}
    )
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    _wait_for(
        lambda: _deployment()["status"],
        lambda status: status == "SUCCESSFUL",
        "the deployment to finish once the hook answers SUCCEEDED",
        300,
    )

    records = _wait_for(
        lambda: _invocations(logs, group, probe),
        lambda recs: any(r["gate"] == "open" for r in recs),
        "the hook's log line for the invocation that answered SUCCEEDED",
        120,
    )
    # The SUCCEEDED invocation is a re-invocation: it carries the hookDetails one IN_PROGRESS answer returned.
    closed_calls = {r["calls"] for r in records if r["gate"] != "open"}
    opened = [r["calls"] for r in records if r["gate"] == "open"]
    assert opened[0] - 1 in closed_calls, (
        f"SUCCEEDED invocation carried call count {opened[0]!r}, not one past any IN_PROGRESS "
        f"answer's count {sorted(closed_calls)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
