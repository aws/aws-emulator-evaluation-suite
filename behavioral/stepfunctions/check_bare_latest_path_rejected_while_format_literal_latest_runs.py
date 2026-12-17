"""bare-latest-path-rejected-while-format-literal-latest-runs."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bare-latest-path-rejected-while-format-literal-latest-runs"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_FORMAT_EXPR = (
    "States.Format('arn:aws:lambda:{}:{}:function:my-function:$LATEST', "
    "States.ArrayGetItem(States.StringSplit($$.Execution.Id, ':'),3), "
    "States.ArrayGetItem(States.StringSplit($$.Execution.Id, ':'),4))"
)

_LITERAL_DEF = json.dumps({
    "StartAt": "BuildArn",
    "States": {
        "BuildArn": {"Type": "Pass", "Parameters": {"lambda_arn.$": _FORMAT_EXPR}, "End": True},
    },
})

_BARE_DEF = json.dumps({
    "StartAt": "BuildArn",
    "States": {"BuildArn": {"Type": "Pass", "Parameters": {"x.$": "$LATEST"}, "End": True}},
})

_SM_ARN = re.compile(r"^arn:aws[a-z-]*:states:([a-z0-9-]+):(\d{12}):stateMachine:([A-Za-z0-9_-]+)$")
_EXEC_ARN = re.compile(
    r"^arn:aws[a-z-]*:states:([a-z0-9-]+):(\d{12}):execution:([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _refused_create(ctx, sfn, **kwargs) -> tuple[str, str]:
    """``(code, message)`` CreateStateMachine refuses with; an accepted machine is deleted and raises."""
    try:
        result = sfn.create_state_machine(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda a=result["stateMachineArn"]: _delete_machine(ctx, sfn, a))
    raise AssertionError(f"expected CreateStateMachine to be refused, but it succeeded: {result!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnlit-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the idle machine and poll until it reads DELETING or absent."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 60.0) - 5.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after DeleteStateMachine")
        time.sleep(2.0)


def _create_with_role_retry(sfn, **kwargs) -> dict:
    """CreateStateMachine, retried while the freshly created role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _wait_execution(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 30.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc['status']!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A bare "$LATEST" path is an undefined variable and CreateStateMachine refuses it, while the
    same text inside a States.Format string literal is plain text: the definition validates OK,
    creates, and the execution outputs a Lambda ARN built from its own execution ARN.
    """
    sfn = ctx.client("stepfunctions")

    literal = sfn.validate_state_machine_definition(definition=_LITERAL_DEF, type="STANDARD")
    assert (literal["result"], literal["diagnostics"]) == ("OK", []), (
        f"the literal '$LATEST' definition did not validate clean: {literal!r}"
    )

    bare = sfn.validate_state_machine_definition(definition=_BARE_DEF, type="STANDARD")
    undefined = (
        "Variable 'LATEST' referenced in the field 'x.$' is not defined. "
        "Use Assign to define the variable."
    )
    want_diag = [{"severity": "ERROR", "code": "UNDEFINED_VARIABLE", "message": undefined,
                  "location": "/States/BuildArn/Parameters"}]
    assert (bare["result"], bare["diagnostics"]) == ("FAIL", want_diag), (
        f"a bare '$LATEST' path validated as {bare['result']!r} with {bare['diagnostics']!r}"
    )

    role_arn = _make_role(ctx)

    good_name = ctx.unique_name("sim2real-sfnlit-ok-")
    created = _create_with_role_retry(
        sfn, name=good_name, definition=_LITERAL_DEF, roleArn=role_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    sm_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda a=sm_arn: _delete_machine(ctx, sfn, a))
    m = _SM_ARN.match(sm_arn)
    assert m and m.group(1) == ctx.region and m.group(3) == good_name, (
        f"stateMachineArn has an unexpected shape: {sm_arn!r}"
    )

    exec_arn = sfn.start_execution(stateMachineArn=sm_arn)["executionArn"]
    em = _EXEC_ARN.match(exec_arn)
    assert em and em.group(1) == ctx.region and em.group(3) == good_name, (
        f"executionArn has an unexpected shape: {exec_arn!r}"
    )
    done = _wait_execution(ctx, sfn, exec_arn)
    assert done["status"] == "SUCCEEDED", (
        f"the literal '$LATEST' execution ended {done['status']!r}: "
        f"{done.get('error')!r} {done.get('cause')!r}"
    )
    region, account = exec_arn.split(":")[3], exec_arn.split(":")[4]
    want = {"lambda_arn": f"arn:aws:lambda:{region}:{account}:function:my-function:$LATEST"}
    got = json.loads(done["output"])
    assert got == want, f"execution output was {got!r}, expected {want!r}"

    bad_name = ctx.unique_name("sim2real-sfnlit-bad-")
    refused = _refused_create(
        ctx, sfn, name=bad_name, definition=_BARE_DEF, roleArn=role_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    want = (
        "InvalidDefinition",
        f"Invalid State Machine Definition: 'UNDEFINED_VARIABLE: {undefined} "
        "at /States/BuildArn/Parameters'",
    )
    assert refused == want, f"a bare '$LATEST' create answered {refused!r}, expected {want!r}"

    bad_arn = sm_arn.rsplit(":", 1)[0] + ":" + bad_name
    code, message = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=bad_arn))
    assert (
        code == "StateMachineDoesNotExist"
        and message.startswith("State Machine Does Not Exist: '")
        and message.endswith(f":stateMachine:{bad_name}'")
    ), (
        f"the refused machine reads as {code!r} {message!r}, expected StateMachineDoesNotExist "
        "naming the machine ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
