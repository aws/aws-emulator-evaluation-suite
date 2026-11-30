"""inputpath-hands-a-lambda-task-only-the-selected-node."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inputpath-hands-a-lambda-task-only-the-selected-node"
GROUP = "input-processing"
SERVICES = ["lambda", "stepfunctions"]

# The function reports back exactly the event it was handed, so the consumer side is graded.
_HANDLER = """
def handler(event, context):
    keys = sorted(event) if isinstance(event, dict) else None
    return {"seen": event, "seenKeys": keys}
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _drop_role(iam, role: str, policies: tuple[str, ...]) -> None:
    for policy in policies:
        _teardown(lambda p=policy: iam.delete_role_policy(RoleName=role, PolicyName=p),
                  "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the echo function, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source()},
                Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return arn


def _delete_state_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone.

    Every execution has ended by now, so nothing the deletion runs still uses the role.
    """
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30s after its delete")


def _create_state_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """Create the state machine, retrying while Step Functions cannot yet assume the new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _finish(sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after 120s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda task with InputPath receives only the JSON node the path selects, while the same
    task without InputPath in the same run receives the whole state input.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_role = ctx.unique_name("sim2real-xsvc-ipfn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, fn_role, ()))

    fn_name = ctx.unique_name("sim2real-xsvc-ipecho-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, fn_role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    sm_role = ctx.unique_name("sim2real-xsvc-ipsm-")
    sm_role_arn = iam.create_role(
        RoleName=sm_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, sm_role, ("invoke-echo",)))
    iam.put_role_policy(
        RoleName=sm_role, PolicyName="invoke-echo",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": [fn_arn, f"{fn_arn}:*"]}],
        }),
    )

    def task(**extra) -> dict:
        return {
            "Type": "Task",
            "Resource": "arn:aws:states:::lambda:invoke",
            "Parameters": {"FunctionName": fn_arn, "Payload.$": "$"},
            "ResultSelector": {"reported.$": "$.Payload"},
            **extra,
        }

    definition = json.dumps({
        "StartAt": "Unfiltered",
        "States": {
            "Unfiltered": task(ResultPath="$.unfiltered", Next="Filtered"),
            "Filtered": task(InputPath="$.order.lines[1]", ResultPath="$.filtered", End=True),
        },
    })
    sm_name = ctx.unique_name("sim2real-xsvc-ipsm-")
    sm_arn = _create_state_machine(sfn, sm_name, definition, sm_role_arn)
    ctx.on_cleanup(lambda: _delete_state_machine(sfn, sm_arn))
    # fixed-wait: IAM exposes no signal that a new role is assumable by the Task's service call.
    time.sleep(15)

    second_line = {"sku": "WIDGET-7", "qty": 4}
    payload = {
        "order": {"id": "ord-1001", "lines": [{"sku": "BOLT-2", "qty": 9}, second_line]},
        "customer": {"name": "Jane Doe", "tier": "gold"},
    }
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("ip-"), input=json.dumps(payload),
    )["executionArn"]
    desc = _finish(sfn, exec_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    unfiltered = out["unfiltered"]["reported"]
    assert unfiltered["seen"] == payload, (
        f"the task without InputPath was handed {unfiltered['seen']!r}, expected {payload!r}"
    )
    filtered = out["filtered"]["reported"]
    assert filtered["seen"] == second_line, (
        f"the task with InputPath $.order.lines[1] was handed {filtered['seen']!r}, "
        f"expected {second_line!r}"
    )
    assert filtered["seenKeys"] == ["qty", "sku"], (
        f"the filtered task saw keys {filtered['seenKeys']!r}, expected only ['qty', 'sku']"
    )
    # InputPath narrows only what the task receives; ResultPath merges into the full state input.
    assert out["order"] == payload["order"] and out["customer"] == payload["customer"], (
        f"state output lost the unselected input: keys {sorted(out)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
