"""continue-with-an-unlisted-hook-id-rejected-while-a-lambda-and-pause-hook-hold-a-stage."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "continue-with-an-unlisted-hook-id-rejected-while-a-lambda-and-pause-hook-hold-a-stage"
GROUP = "deployment-hooks"
SERVICES = ["ecs", "lambda"]

# AWS-published Amazon Linux 2023 image, pinned by digest; desiredCount 0 never starts it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_HANDLER = """
def handler(event, context):
    return {"hookStatus": "SUCCEEDED"}
"""
_NOT_PAUSED = "Provided hookId is either completed, unavailable, or not associated with the given Resource ARN"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` meets; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; on timeout raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, name: str, service: str, statements: list | None) -> str:
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="hook", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _function(lam, name: str, role_arn: str) -> str:
    """Create the hook function, retrying while its new execution role cannot yet be assumed."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="hook.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _drop_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With a Lambda hook and a pause hook at one stage, the stage holds after the function answers
    SUCCEEDED; only the pause hook has a hookId, an unlisted one is refused, and the listed one releases it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/pause-lifecycle-hooks.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html
    """
    ecs = ctx.client("ecs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_name = ctx.unique_name("sim2real-xsvc-pairhook-")
    fn_arn_expected = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    # No logging permission: the function writes nothing outside its answer.
    exec_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-pairexec-"), "lambda.amazonaws.com", None)
    hook_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-pairinv-"), "ecs.amazonaws.com",
                      [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_expected}])
    fn_arn = _function(lam, fn_name, exec_role)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    assert fn_arn == fn_arn_expected, f"function ARN {fn_arn!r} is not the documented form for {fn_name!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    time.sleep(10)  # fixed-wait: IAM exposes no condition that says the new hook role is assumable

    cluster = ctx.unique_name("sim2real-xsvc-pairhook-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    net = ctx.network()
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-pairhook-td-"),
        requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "60"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]), "ClientException"))
    ctx.on_cleanup(_teardown(lambda: ecs.deregister_task_definition(taskDefinition=td_arn), "ClientException"))

    service = ctx.unique_name("pairhook-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td_arn, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [
            {"targetType": "AWS_LAMBDA", "hookTargetArn": fn_arn, "roleArn": hook_role,
             "lifecycleStages": ["PRE_SCALE_UP"]},
            {"targetType": "PAUSE", "lifecycleStages": ["PRE_SCALE_UP"],
             "timeoutConfiguration": {"timeoutInMinutes": 30, "action": "ROLLBACK"}},
        ]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    deployment = _until(
        lambda: ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"],
        lambda deps: len(deps) == 1, "the service's first deployment", 90,
    )[0]["serviceDeploymentArn"]

    def _read() -> dict:
        found = ecs.describe_service_deployments(serviceDeploymentArns=[deployment])
        assert found["failures"] == [], f"describing the deployment failed: {found['failures']!r}"
        return found["serviceDeployments"][0]

    def _by_type(dep: dict, target_type: str) -> list:
        return [h for h in dep.get("lifecycleHookDetails", []) if h.get("targetType") == target_type]

    held = _until(
        _read,
        lambda d: [h.get("status") for h in _by_type(d, "AWS_LAMBDA")] == ["SUCCEEDED"]
        and [h.get("status") for h in _by_type(d, "PAUSE")] == ["AWAITING_ACTION"],
        "the Lambda hook SUCCEEDED beside the pause hook AWAITING_ACTION", 300,
    )
    assert held["status"] == "IN_PROGRESS", f"deployment {held['status']!r} while its pause awaits action"
    assert held.get("lifecycleStage") == "PRE_SCALE_UP", (
        f"deployment held at {held.get('lifecycleStage')!r}, expected 'PRE_SCALE_UP'"
    )
    lambda_hook = _by_type(held, "AWS_LAMBDA")[0]
    pause_hook = _by_type(held, "PAUSE")[0]
    assert lambda_hook.get("targetArn") == fn_arn, "the Lambda hook detail does not name the hook function"
    assert "targetArn" not in pause_hook, "the pause hook detail carries a target ARN"
    assert "hookId" not in lambda_hook, "the Lambda hook detail carries a hookId; only a pause hook takes one"
    pause_id = pause_hook.get("hookId", "")
    assert pause_id.startswith("ecs-pause-"), f"the pause hook's hookId has the shape {pause_id[:10]!r}..."
    # A well-formed pause hookId, the listed id reversed, that no lifecycleHookDetails entry carries.
    unlisted = "ecs-pause-" + pause_id[len("ecs-pause-"):][::-1]
    assert unlisted != pause_id, "the unlisted hookId collides with the listed one"

    got = _refused(lambda: ecs.continue_service_deployment(
        serviceDeploymentArn=deployment, hookId=unlisted, action="CONTINUE"))
    assert got == ("InvalidParameterException", _NOT_PAUSED), (
        f"continuing with a pause hookId the deployment never listed gave {got!r}"
    )
    after = _read()
    assert after["status"] == "IN_PROGRESS", f"the refused call moved the deployment to {after['status']!r}"
    assert [h.get("hookId") for h in _by_type(after, "PAUSE") if h.get("status") == "AWAITING_ACTION"] == [pause_id], (
        "the refused call released the pause hook"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=deployment, hookId=pause_id, action="CONTINUE")
    _until(lambda: _read()["status"], lambda s: s == "SUCCESSFUL",
           "the deployment released by the pause hook's own hookId to succeed", 300)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
