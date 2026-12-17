"""create-service-rejects-lambda-hook-without-target-arn."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-service-rejects-lambda-hook-without-target-arn"
GROUP = "deployments"
SERVICES = ["ecs"]

_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = """
def handler(event, context):
    return {"hookStatus": "SUCCEEDED"}
"""
_EXPECTED_MESSAGE = "Role arn or Hook Target arn is missing for one or more deployment lifecycle hooks"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _new_role(ctx, iam, name: str, service_principal: str) -> str:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": service_principal},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _until_propagated(call, codes: set[str]):
    """Retry a fresh role's first use while IAM propagates, at most 10 attempts with backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError("unreachable")


def _remove_service(ecs, cluster: str, service: str) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    deadline = time.monotonic() + 180
    while True:
        svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if not svc or svc[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {svc[0]['status']!r} after 180s")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:control",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
)
def run(ctx) -> None:
    """CreateService refuses an AWS_LAMBDA lifecycle hook that names no hookTargetArn and creates
    no service, while the same hook naming the function's ARN is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentLifecycleHook.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cluster = ctx.unique_name("sim2real-hooknt-")
    refused_name = ctx.unique_name("sim2real-hooknt-bad-")
    control_name = ctx.unique_name("sim2real-hooknt-ok-")
    fn = ctx.unique_name("sim2real-hooknt-fn-")

    exec_name = ctx.unique_name("sim2real-hooknt-exec-")
    exec_arn = _new_role(ctx, iam, exec_name, "lambda.amazonaws.com")
    iam.attach_role_policy(RoleName=exec_name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=exec_name, PolicyArn=_BASIC), "NoSuchEntity"
    ))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    fn_arn = _until_propagated(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.12", Role=exec_arn, Handler="index.handler",
            Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
        )["FunctionArn"],
        {"InvalidParameterValueException"},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    invoker_name = ctx.unique_name("sim2real-hooknt-ecs-")
    invoker_arn = _new_role(ctx, iam, invoker_name, "ecs.amazonaws.com")
    iam.put_role_policy(
        RoleName=invoker_name, PolicyName="invoke",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}
        ]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=invoker_name, PolicyName="invoke"), "NoSuchEntity"
    ))

    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-hooknt-td-"),
        requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{
            "name": "app",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023"
                     "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda",
            "command": ["sleep", "60"],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td_arn)
        ecs.delete_task_definitions(taskDefinitions=[td_arn])

    ctx.on_cleanup(_drop_td)

    net = ctx.network()

    def _create(name: str, hook: dict):
        return ecs.create_service(
            cluster=cluster, serviceName=name, taskDefinition=td_arn, desiredCount=0,
            launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": net.subnet_ids[:1], "securityGroups": [net.security_group_id],
            }},
            deploymentConfiguration={
                "strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [hook],
            },
            tags=[{"key": "sim2real", "value": CHECK}],
        )["service"]

    untargeted = {"targetType": "AWS_LAMBDA", "roleArn": invoker_arn, "lifecycleStages": ["PRE_SCALE_UP"]}
    ctx.on_cleanup(_teardown(lambda: _remove_service(ecs, cluster, refused_name),
                             "ServiceNotFoundException"))
    code, message = _refusal(lambda: _create(refused_name, untargeted))
    assert (code, message) == ("InvalidParameterException", _EXPECTED_MESSAGE), (
        f"an AWS_LAMBDA hook with no hookTargetArn was refused with {(code, message)!r}"
    )
    refused = ecs.describe_services(cluster=cluster, services=[refused_name])
    assert refused["services"] == [] and [f["reason"] for f in refused["failures"]] == ["MISSING"], (
        f"the refused service is visible: services {[s['status'] for s in refused['services']]!r}, "
        f"failures {refused['failures']!r}"
    )

    targeted = dict(untargeted, hookTargetArn=fn_arn)
    created = _until_propagated(lambda: _create(control_name, targeted), {"InvalidParameterException"})
    ctx.on_cleanup(lambda: _remove_service(ecs, cluster, control_name))
    hooks = created["deploymentConfiguration"]["lifecycleHooks"]
    assert [(h["targetType"], h.get("hookTargetArn")) for h in hooks] == [("AWS_LAMBDA", fn_arn)], (
        f"the accepted service's hooks are {hooks!r}"
    )
    listed = ecs.describe_services(cluster=cluster, services=[control_name])["services"]
    assert [s["status"] for s in listed] == ["ACTIVE"], (
        f"the accepted service reads back as {[s['status'] for s in listed]!r}, expected ['ACTIVE']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
