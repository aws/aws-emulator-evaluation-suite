"""maintenance-window-lambda-task-qualifier-invokes-the-aliased-version."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-lambda-task-qualifier-invokes-the-aliased-version"
GROUP = "maintenance-window-tasks"
SERVICES = ["lambda", "ssm"]

_DONE = ("SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING")

# The function records which version ran, the build marker it was configured with and the event.
_HANDLER = '''
import json
import os

import boto3


def handler(event, context):
    boto3.client("ssm").put_parameter(
        Name=os.environ["RECORD"],
        Value=json.dumps({"version": context.function_version,
                          "marker": os.environ["MARKER"], "event": event}),
        Type="String",
        Overwrite=True,
    )
    return {"ok": True}
'''


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(iam, name: str, service: str, policy: dict) -> str:
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, env: dict) -> str:
    """Create the function, retrying while its new role is not yet assumable by Lambda."""
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip()}, Timeout=30, MemorySize=128,
                Environment={"Variables": env}, Tags={"sim2real": CHECK})["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


def _settled(lam, name: str) -> None:
    """Poll until the function's last update finished successfully."""
    for _ in range(60):
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") == "Successful":
            return
        if cfg.get("LastUpdateStatus") == "Failed" or cfg.get("State") == "Failed":
            raise AssertionError(f"function update failed: {cfg.get('LastUpdateStatusReason')!r}")
        time.sleep(2)
    raise AssertionError("the function never settled after its update")


def _one_shot_schedule() -> str:
    """An ``at()`` schedule on the UTC minute two minutes ahead, so the window opens once."""
    at = datetime.now(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=2)
    return f"at({at:%Y-%m-%dT%H:%M:%S})"


def _finished_run(ctx, ssm, window_id: str) -> dict:
    """Poll the window's executions until one reaches a finished status."""
    left = ctx.time_left()
    budget = min(300.0, left - 60) if left is not None else 300.0
    deadline = time.monotonic() + budget
    while True:
        pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(
            WindowId=window_id)
        runs = [r for p in pages for r in p["WindowExecutions"] if r["Status"] in _DONE]
        if runs:
            return runs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"window {window_id} had no finished execution in {budget:.0f}s")
        time.sleep(2)


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "plane:data",
    "dp:api",
    "timing:real-time",
)
def run(ctx) -> None:
    """A LAMBDA window task whose Qualifier is an alias invokes the version the alias points at,
    not $LATEST, with the window execution id substituted into its Payload.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_MaintenanceWindowLambdaParameters.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/maintenance-window-tasks-pseudo-parameters.html
    """
    ssm = ctx.client("ssm")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_name = ctx.unique_name("sim2real-xsvc-mwqual-")
    record = "/" + ctx.unique_name("sim2real-xsvc-mwqual-")
    record_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{record}"
    fn_arn_form = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    fn_role = ctx.unique_name("sim2real-xsvc-mwqualfn-")
    fn_role_arn = _role(iam, fn_role, "lambda.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ssm:PutParameter", "Resource": record_arn}]})
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), "NoSuchEntity"))

    win_role = ctx.unique_name("sim2real-xsvc-mwqualwin-")
    win_role_arn = _role(iam, win_role, "ssm.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": [fn_arn_form, f"{fn_arn_form}:*"]}]})
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, win_role), "NoSuchEntity"))

    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=record), "ParameterNotFound"))
    fn_arn = _create_function(lam, fn_name, fn_role_arn, {"RECORD": record, "MARKER": "published"})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert fn_arn == fn_arn_form, f"function ARN {fn_arn!r} is not the form the window role grants"
    _settled(lam, fn_name)

    version = lam.publish_version(FunctionName=fn_name)["Version"]
    lam.create_alias(FunctionName=fn_name, Name="live", FunctionVersion=version)
    # $LATEST moves on after the publish, so only the aliased version still carries this marker.
    lam.update_function_configuration(
        FunctionName=fn_name, Environment={"Variables": {"RECORD": record, "MARKER": "unpublished"}})
    _settled(lam, fn_name)

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mwqual-"), Schedule=_one_shot_schedule(),
        Duration=1, Cutoff=0, AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["WindowId"]
    ctx.on_cleanup(_teardown(lambda w=window_id: ssm.delete_maintenance_window(WindowId=w),
                             "DoesNotExistException"))

    payload = {"window": "{{WINDOW_ID}}", "windowExecution": "{{WINDOW_EXECUTION_ID}}"}
    ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=fn_arn, TaskType="LAMBDA", ServiceRoleArn=win_role_arn,
        Priority=1, TaskInvocationParameters={
            "Lambda": {"Qualifier": "live", "Payload": json.dumps(payload).encode()}})

    finished = _finished_run(ctx, ssm, window_id)
    assert finished["Status"] == "SUCCESS", (
        f"window execution ended {finished['Status']!r}: {finished.get('StatusDetails')!r}"
    )

    seen = json.loads(ssm.get_parameter(Name=record)["Parameter"]["Value"])
    assert seen["version"] == version, (
        f"the window invoked version {seen['version']!r}, expected the aliased version {version!r}"
    )
    assert seen["marker"] == "published", (
        f"the invoked code carried marker {seen['marker']!r}, expected the published 'published'"
    )
    expected_event = {"window": window_id, "windowExecution": finished["WindowExecutionId"]}
    assert seen["event"] == expected_event, (
        f"the function received {sorted(seen['event'])!r} with unresolved placeholders "
        f"{sorted(k for k, v in seen['event'].items() if '{{' in str(v))!r}"
    )
    history = [h for p in ssm.get_paginator("get_parameter_history").paginate(Name=record)
               for h in p["Parameters"]]
    assert len(history) == 1, f"the function ran {len(history)} times, expected exactly once"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
