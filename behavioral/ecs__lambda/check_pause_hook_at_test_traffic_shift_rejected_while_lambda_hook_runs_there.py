"""pause-hook-at-test-traffic-shift-rejected-while-lambda-hook-runs-there."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-hook-at-test-traffic-shift-rejected-while-lambda-hook-runs-there"
GROUP = "deployment-lifecycle-hooks"
SERVICES = ["ecs", "lambda"]

# AWS-published Amazon Linux 2023 image index, pinned by digest; desiredCount 0 never pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)

_HOOK_SOURCE = """
import json
import os


def handler(event, context):
    print(json.dumps({
        "probe": os.environ["PROBE"],
        "stage": event.get("lifecycleStage"),
        "service": (event.get("executionDetails") or {}).get("serviceArn"),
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


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, ok, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    return buf.getvalue()


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, principal: str, statement: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-pauserej-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: _remove_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="hook",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return arn


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it gone; a buffered flush can recreate it."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        if any(g["logGroupName"] == name for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


def _stages_seen(logs, group: str, probe: str) -> list:
    try:
        events = [e for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{probe}"') for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    out = []
    for e in events:
        line = e["message"].strip()
        if line.startswith("{"):
            rec = json.loads(line)
            if rec.get("probe") == probe:
                out.append(rec)
    return out


def _retire_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[service],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 150})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A PAUSE hook at TEST_TRAFFIC_SHIFT is refused at CreateService and creates no service, while a
    Lambda hook at that stage is accepted and invoked there, and PAUSE at POST_TEST_TRAFFIC_SHIFT is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html
    """
    ecs = ctx.client("ecs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-tts-")
    probe = ctx.unique_name("tts-")
    group = f"/aws/lambda/{fn_name}"
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    exec_role = _role(ctx, iam, "lambda.amazonaws.com", {
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                     f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"]})
    invoke_role = _role(ctx, iam, "ecs.amazonaws.com",
                        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})

    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn_name, Runtime="python3.13", Role=exec_role,
                                Handler="hook.handler", Code={"ZipFile": _package()}, Timeout=30,
                                Environment={"Variables": {"PROBE": probe}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created execution role is not assumable by Lambda at once.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    # IAM exposes no readiness signal for the new invoke role; a short pause precedes first use.
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    net = ctx.network()
    cluster = ctx.unique_name("sim2real-xsvc-ttsc-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-ttstd-"), requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "300"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    def _service(name: str, hook: dict) -> dict:
        return ecs.create_service(
            cluster=cluster, serviceName=name, taskDefinition=td_arn, desiredCount=0, launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
                "assignPublicIp": "ENABLED"}},
            deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [hook]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["service"]

    # Positive control: a Lambda hook at TEST_TRAFFIC_SHIFT is accepted and runs at that stage.
    lambda_svc = ctx.unique_name("ttslam-")
    _service(lambda_svc, {"targetType": "AWS_LAMBDA", "hookTargetArn": fn_arn, "roleArn": invoke_role,
                          "lifecycleStages": ["TEST_TRAFFIC_SHIFT"]})
    ctx.on_cleanup(lambda: _retire_service(ecs, cluster, lambda_svc))
    seen = _until(lambda: _stages_seen(logs, group, probe), lambda recs: len(recs) >= 1,
                  "an invocation of the TEST_TRAFFIC_SHIFT Lambda hook", 240)
    assert {r["stage"] for r in seen} == {"TEST_TRAFFIC_SHIFT"}, (
        f"the Lambda hook ran at stages {sorted({r['stage'] for r in seen})!r}, expected only TEST_TRAFFIC_SHIFT"
    )

    # The one break: the same stage with a PAUSE hook.
    pause_svc = ctx.unique_name("ttspause-")
    pause_hook = {"targetType": "PAUSE", "lifecycleStages": ["TEST_TRAFFIC_SHIFT"]}

    def _attempt():
        made = _service(pause_svc, pause_hook)
        ctx.on_cleanup(lambda: _retire_service(ecs, cluster, pause_svc))
        return made

    code, message = _refusal(_attempt)
    assert (code, message) == ("InvalidParameterException", "Invalid lifecycle stage provided for Pause Hook"), (
        f"PAUSE hook at TEST_TRAFFIC_SHIFT answered {(code, message)!r}"
    )
    described = ecs.describe_services(cluster=cluster, services=[pause_svc])
    assert described["services"] == [] and [f["reason"] for f in described["failures"]] == ["MISSING"], (
        f"the refused service exists after all: services {described['services']!r}, failures {described['failures']!r}"
    )

    # The legal neighbour: PAUSE one stage later is accepted under the same name.
    accepted = _service(pause_svc, {"targetType": "PAUSE", "lifecycleStages": ["POST_TEST_TRAFFIC_SHIFT"]})
    ctx.on_cleanup(lambda: _retire_service(ecs, cluster, pause_svc))
    hooks = accepted["deploymentConfiguration"]["lifecycleHooks"]
    assert [(h.get("targetType"), h.get("lifecycleStages")) for h in hooks] == [
        ("PAUSE", ["POST_TEST_TRAFFIC_SHIFT"])], f"accepted service stored hooks {hooks!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
