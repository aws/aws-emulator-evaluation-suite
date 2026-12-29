"""legacy-lambda-task-in-another-region-rejected-as-states-runtime."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-lambda-task-in-another-region-rejected-as-states-runtime"
GROUP = "execution-history"
SERVICES = ["stepfunctions"]

_HANDLER = "def handler(event, context):\n    return {'seen': event.get('token')}\n"
_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ASSUME_LAG = "is not authorized to assume the provided role"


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _until_role_usable(code: str, call, attempts: int = 8):
    """Retry ``call`` while a role created moments ago is still refused with ``code``."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _finished(ctx, sfn, arn: str) -> dict:
    """Describe ``arn`` until it leaves RUNNING, within the check's remaining budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never left RUNNING: {desc['status']!r}")
        time.sleep(2)


def _history(sfn, arn: str) -> list:
    events, token = [], None
    while True:
        page = sfn.get_execution_history(executionArn=arn,
                                         **({"nextToken": token} if token else {}))
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events


def _machine(ctx, sfn, role_arn: str, target: str) -> str:
    name = ctx.unique_name("sim2real-behav-sfnxr-")
    definition = {"StartAt": "Call",
                  "States": {"Call": {"Type": "Task", "Resource": target, "End": True}}}
    arn = sfn.create_state_machine(name=name, definition=json.dumps(definition), roleArn=role_arn,
                                   tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _run_control(ctx, sfn, machine_arn: str, attempts: int = 6) -> tuple[dict, list]:
    """Run the in-Region machine, re-running only while the new role cannot yet be assumed."""
    for attempt in range(attempts):
        ex = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"token": "near"}))
        desc = _finished(ctx, sfn, ex["executionArn"])
        if desc["status"] == "SUCCEEDED" or _ASSUME_LAG not in desc.get("cause", ""):
            return desc, _history(sfn, ex["executionArn"])
        time.sleep(min(2.0 * 2 ** attempt, 16.0))
    raise AssertionError(f"the role never became assumable by Step Functions: {desc!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A legacy Lambda Task whose function ARN names another Region fails the execution with
    States.Runtime and an exact cause before any Lambda event, while the same function's ARN in
    the execution's own Region is invoked and its output returned."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    far_region = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"

    fn_role = ctx.unique_name("sim2real-behav-sfnxrfn-")
    fn_role_arn = iam.create_role(RoleName=fn_role,
                                  AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-behav-sfnxr-")
    near_arn = _until_role_usable("InvalidParameterValueException", lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.12", Role=fn_role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK}))["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    far_arn = near_arn.replace(f":lambda:{ctx.region}:", f":lambda:{far_region}:", 1)
    assert far_arn != near_arn and far_arn.endswith(f":function:{fn_name}"), (
        f"function ARN {near_arn!r} does not carry the Region {ctx.region!r}"
    )

    sm_role = ctx.unique_name("sim2real-behav-sfnxrsm-")
    sm_role_arn = iam.create_role(RoleName=sm_role,
                                  AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sm_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=sm_role, PolicyName="invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": [near_arn, far_arn]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=sm_role, PolicyName="invoke"),
                             "NoSuchEntity"))

    near_machine = _machine(ctx, sfn, sm_role_arn, near_arn)
    far_machine = _machine(ctx, sfn, sm_role_arn, far_arn)

    near, near_events = _run_control(ctx, sfn, near_machine)
    assert near["status"] == "SUCCEEDED", f"in-Region execution ended {near!r}"
    assert json.loads(near["output"]) == {"seen": "near"}, f"control output {near['output']!r}"
    near_kinds = [e["type"] for e in near_events]
    assert "LambdaFunctionSucceeded" in near_kinds, f"control history types {near_kinds!r}"
    scheduled = [e["lambdaFunctionScheduledEventDetails"]["resource"] for e in near_events
                 if e["type"] == "LambdaFunctionScheduled"]
    assert scheduled == [near_arn], f"control scheduled {scheduled!r}, expected the in-Region ARN"

    ex = sfn.start_execution(stateMachineArn=far_machine, input=json.dumps({"token": "far"}))
    far = _finished(ctx, sfn, ex["executionArn"])
    expected_cause = (
        "An error occurred while executing the state 'Call' (entered at the event id #2). "
        f"The resource belongs to a different region from the running execution. "
        f"Expected '{ctx.region}', was '{far_region}'."
    )
    assert far["status"] == "FAILED", f"other-Region execution ended {far!r}"
    assert (far.get("error"), far.get("cause")) == ("States.Runtime", expected_cause), (
        f"other-Region execution failed with {far.get('error')!r}: {far.get('cause')!r}"
    )
    assert "output" not in far, f"a failed execution carried output {far['output']!r}"

    far_events = _history(sfn, ex["executionArn"])
    far_kinds = [e["type"] for e in far_events]
    assert far_kinds == ["ExecutionStarted", "TaskStateEntered", "ExecutionFailed"], (
        f"other-Region history types {far_kinds!r}"
    )
    assert not [k for k in far_kinds if k.startswith("LambdaFunction")], (
        f"a Lambda event was recorded for a function in another Region: {far_kinds!r}"
    )
    failed = far_events[-1]["executionFailedEventDetails"]
    assert (failed.get("error"), failed.get("cause")) == ("States.Runtime", expected_cause), (
        f"ExecutionFailed details {failed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
