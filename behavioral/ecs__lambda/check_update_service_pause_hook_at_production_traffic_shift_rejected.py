"""update-service-pause-hook-at-production-traffic-shift-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-pause-hook-at-production-traffic-shift-rejected"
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
    print(json.dumps({"probe": os.environ["PROBE"], "stage": event.get("lifecycleStage"),
                      "deployment": event.get("resourceArn")}))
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


def _refused(call) -> tuple:
    """``(code, message)`` the call raises; an accepted call raises an AssertionError instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _settle(read, ok, label: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        cur = read()
        if ok(cur):
            return cur
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget_s:.0f}s for {label}; last read {cur!r}")
        time.sleep(2)


def _code_zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    return out.getvalue()


def _retire_role(iam, role: str) -> None:
    for pn in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pn)
    iam.delete_role(RoleName=role)


def _new_role(ctx, iam, principal: str, allow: dict) -> str:
    rn = ctx.unique_name("sim2real-xsvc-pts-")
    assume = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=rn, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=rn: _retire_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=rn, PolicyName="allow",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [allow]}))
    return arn


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row miss it; a buffered flush can bring it back."""
    deadline = time.monotonic() + budget_s
    streak = 0
    while streak < 3:
        present = any(g["logGroupName"] == name
                      for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"])
        if present:
            streak = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            streak += 1
        if streak < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} survived {budget_s:.0f}s of deletes")
            time.sleep(2)


def _hook_lines(logs, group: str, probe: str) -> list:
    try:
        events = [e for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{probe}"') for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    lines = []
    for e in events:
        txt = e["message"].strip()
        if txt.startswith("{"):
            rec = json.loads(txt)
            if rec.get("probe") == probe:
                lines.append(rec)
    return lines


def _remove_service(ecs, cluster: str, service: str) -> None:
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
    """UpdateService refuses a PAUSE hook at PRODUCTION_TRAFFIC_SHIFT and leaves the service unchanged
    with no new deployment; the same update with a Lambda hook there is accepted and the hook runs.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html
    """
    ecs = ctx.client("ecs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-pts-")
    probe = ctx.unique_name("pts-")
    group = f"/aws/lambda/{fn_name}"
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    exec_role = _new_role(ctx, iam, "lambda.amazonaws.com", {
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                     f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"]})
    invoke_role = _new_role(ctx, iam, "ecs.amazonaws.com",
                            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})

    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn_name, Runtime="python3.13", Role=exec_role,
                                Handler="hook.handler", Code={"ZipFile": _code_zip()}, Timeout=30,
                                Environment={"Variables": {"PROBE": probe}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # Lambda cannot assume a role created moments ago; retry with backoff.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    net = ctx.network()
    cluster = ctx.unique_name("sim2real-xsvc-ptsc-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-ptstd-"), requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "300"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    service = ctx.unique_name("ptssvc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td_arn, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_service(ecs, cluster, service))

    def _deployment_arns() -> list:
        return [d["serviceDeploymentArn"]
                for d in ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]]

    def _status(arn: str) -> str:
        return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]["status"]

    first = _settle(_deployment_arns, lambda arns: len(arns) == 1, "the first deployment to list", 90)[0]
    _settle(lambda: _status(first), lambda s: s == "SUCCESSFUL", "the first deployment to succeed", 300)

    def _update(hook: dict):
        return ecs.update_service(
            cluster=cluster, service=service, forceNewDeployment=True,
            deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [hook]},
        )

    code, message = _refused(lambda: _update({"targetType": "PAUSE", "lifecycleStages": ["PRODUCTION_TRAFFIC_SHIFT"]}))
    assert (code, message) == ("InvalidParameterException", "Invalid lifecycle stage provided for Pause Hook"), (
        f"PAUSE hook at PRODUCTION_TRAFFIC_SHIFT answered {(code, message)!r}"
    )
    stored = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    assert stored["deploymentConfiguration"].get("lifecycleHooks", []) == [], (
        f"the refused update left hooks {stored['deploymentConfiguration'].get('lifecycleHooks')!r}"
    )
    assert _deployment_arns() == [first], (
        f"the refused update started a deployment: {len(_deployment_arns())} deployment(s) listed, expected 1"
    )

    # The identical update with a Lambda hook at the same stage is accepted and runs there.
    updated = _update({"targetType": "AWS_LAMBDA", "hookTargetArn": fn_arn, "roleArn": invoke_role,
                       "lifecycleStages": ["PRODUCTION_TRAFFIC_SHIFT"]})["service"]
    kept = updated["deploymentConfiguration"]["lifecycleHooks"]
    assert [(h.get("targetType"), h.get("hookTargetArn"), h.get("lifecycleStages")) for h in kept] == [
        ("AWS_LAMBDA", fn_arn, ["PRODUCTION_TRAFFIC_SHIFT"])], f"accepted update stored {len(kept)} hook(s): {kept!r}"
    second = _settle(lambda: [a for a in _deployment_arns() if a != first], lambda a: len(a) == 1,
                     "the deployment the accepted update starts", 90)[0]
    _settle(lambda: _status(second), lambda s: s == "SUCCESSFUL", "the hooked deployment to succeed", 400)
    ran = _settle(lambda: [r for r in _hook_lines(logs, group, probe) if r["deployment"] == second],
                  lambda rows: len(rows) >= 1, "the hook's log line for the new deployment", 120)
    assert {r["stage"] for r in ran} == {"PRODUCTION_TRAFFIC_SHIFT"}, (
        f"hook ran at {sorted({r['stage'] for r in ran})!r}, expected PRODUCTION_TRAFFIC_SHIFT only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
