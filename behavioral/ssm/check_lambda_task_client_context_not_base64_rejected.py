"""lambda-task-client-context-not-base64-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-task-client-context-not-base64-rejected"
GROUP = "maintenance-window-tasks"
SERVICES = ["ssm"]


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the registration was accepted; it should have been refused")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """RegisterTaskWithMaintenanceWindow refuses a LAMBDA ClientContext that is not base64 and
    registers nothing; the same task with base64-encoded JSON is stored with that ClientContext.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_MaintenanceWindowLambdaParameters.html
    """
    ssm = ctx.client("ssm")
    # The window never opens during the check, so the function is only named, never invoked.
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-behav-mwctx-"), Schedule="at(2099-01-01T00:00:00)",
        Duration=1, Cutoff=0, AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["WindowId"]
    ctx.on_cleanup(_teardown(lambda w=window_id: ssm.delete_maintenance_window(WindowId=w),
                             "DoesNotExistException"))
    fn_arn = (f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
              f"{ctx.unique_name('sim2real-behav-mwctx-')}")

    def register(client_context: str):
        return ssm.register_task_with_maintenance_window(
            WindowId=window_id, TaskArn=fn_arn, TaskType="LAMBDA", Priority=1,
            TaskInvocationParameters={"Lambda": {"ClientContext": client_context}})

    got = _refusal(lambda: register("custom=refused"))
    assert got == ("ValidationException",
                   "The ClientContext parameter for Lambda must be valid base64-encoded JSON."), (
        f"a ClientContext that is not base64 was answered {got!r}"
    )
    listed = [t for p in ssm.get_paginator("describe_maintenance_window_tasks").paginate(
        WindowId=window_id) for t in p["Tasks"]]
    assert listed == [], f"the refused registration left {len(listed)} task(s) on the window"

    encoded = base64.b64encode(json.dumps({"custom": {"run": "accepted"}}).encode()).decode()
    task_id = register(encoded)["WindowTaskId"]
    stored = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    kept = stored["TaskInvocationParameters"]["Lambda"].get("ClientContext")
    assert kept == encoded, f"the accepted task stores ClientContext {kept!r}, expected {encoded!r}"
    listed = [t["WindowTaskId"] for p in ssm.get_paginator(
        "describe_maintenance_window_tasks").paginate(WindowId=window_id) for t in p["Tasks"]]
    assert listed == [task_id], f"the window lists {len(listed)} task(s), expected the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
