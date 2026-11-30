"""create-state-machine-keeps-a-role-only-lambda-trusts-and-runs-once-trust-names-states."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-keeps-a-role-only-lambda-trusts-and-runs-once-trust-names-states"
GROUP = "execution-role"
SERVICES = ["iam", "lambda", "stepfunctions"]

_HANDLER = """
def handler(event, context):
    return {"tripled": event["n"] * 3}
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


def _trust(*services: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": list(services)},
                       "Action": "sts:AssumeRole"}],
    })


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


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


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """CreateStateMachine accepts and stores a role whose trust admits only Lambda; once the same
    role's trust also names Step Functions, an execution invokes the function through it.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-xsvc-lonly-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-triple-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    # The role is new: Lambda refuses it with InvalidParameterValueException until it propagates.
    delay = 2.0
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source()},
                Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    iam.put_role_policy(
        RoleName=role, PolicyName="invoke-triple",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": [fn_arn, f"{fn_arn}:*"]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke-triple"), "NoSuchEntity"))

    definition = json.dumps({
        "StartAt": "Triple",
        "States": {"Triple": {
            "Type": "Task",
            "Resource": "arn:aws:states:::lambda:invoke",
            "Parameters": {"FunctionName": fn_arn, "Payload.$": "$"},
            "OutputPath": "$.Payload",
            "End": True,
        }},
    })
    sm_name = ctx.unique_name("sim2real-xsvc-lonlysm-")
    sm_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}"

    created = sfn.create_state_machine(
        name=sm_name, definition=definition, roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["stateMachineArn"]
    ctx.on_cleanup(lambda: _delete_state_machine(sfn, created))
    assert created == sm_arn, f"created state machine ARN has shape {created.split(':')[2:6]!r}"
    stored = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert (stored["status"], stored["roleArn"]) == ("ACTIVE", role_arn), (
        f"the state machine was stored as {stored['status']!r} with a different role: "
        f"{stored['roleArn'] == role_arn!r}"
    )

    # The role names Step Functions only now; the execution runs through it.
    iam.update_assume_role_policy(
        RoleName=role, PolicyDocument=_trust("lambda.amazonaws.com", "states.amazonaws.com"))
    trust = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
    principals = trust["Statement"][0]["Principal"]["Service"]
    assert sorted(principals) == ["lambda.amazonaws.com", "states.amazonaws.com"], (
        f"updated trust names {principals!r}"
    )
    # fixed-wait: IAM exposes no signal that the updated trust is in effect for the Task's call.
    time.sleep(15)

    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("trust-"), input=json.dumps({"n": 14}),
    )["executionArn"]
    deadline = time.monotonic() + 120
    while (desc := sfn.describe_execution(executionArn=exec_arn))["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after 120s")
        time.sleep(2)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert json.loads(desc["output"]) == {"tripled": 42}, (
        f"the function's result reached the execution as {desc['output']!r}, expected tripled 42"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
