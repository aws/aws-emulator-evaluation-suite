"""intrinsic-math-add-outside-int32-range-fails."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-add-outside-int32-range-fails"
GROUP = "intrinsic_functions"
SERVICES = ['stepfunctions']

_SFN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, statements=None):
    """An execution role for this check's state machine, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_SFN_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="task"), "NoSuchEntity"))
    return arn


def _machine(ctx, definition, *, sm_type="EXPRESS", statements=None):
    """Create a state machine; a fresh role takes a few seconds before it may be assumed."""
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx, statements)
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, type=sm_type,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _sync(ctx, sm_arn, payload=None):
    """Run an EXPRESS machine synchronously and return the StartSyncExecution response."""
    sfn = ctx.client("stepfunctions")
    return sfn.start_sync_execution(stateMachineArn=sm_arn, input=json.dumps(payload or {}))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.MathAdd over a value outside -2147483648..2147483647 fails the execution with
    States.Runtime naming the intrinsic, and leaves no output.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    expr = "States.MathAdd($.v, 1)"
    definition = {"StartAt": "P", "States": {"P": {"Type": "Pass",
        "Parameters": {"r.$": expr}, "End": True}}}
    sm_arn = _machine(ctx, definition)
    ok = _sync(ctx, sm_arn, {"v": 2147483646})
    assert ok["status"] == "SUCCEEDED" and json.loads(ok["output"]) == {"r": 2147483647}, (
        f"control: 2147483646 + 1 must be 2147483647, got {ok['status']!r} {ok.get('output')!r}"
    )
    bad = _sync(ctx, sm_arn, {"v": 2147483648})
    assert bad["status"] == "FAILED", f"an out-of-range argument must fail, got {bad['status']!r} {bad.get('output')!r}"
    _OUT_OF_RANGE = ("States.Runtime", (
        f"An error occurred while executing the state 'P' (entered at the event id #2). "
        f"There was an error while evaluating the intrinsic function: {expr}. "
        f"Invalid arguments in States.MathAdd"
    ))
    assert (bad.get("error"), bad.get("cause")) == _OUT_OF_RANGE, (
        f"expected {_OUT_OF_RANGE!r}, got {(bad.get('error'), bad.get('cause'))!r}"
    )
    assert bad.get("output") is None, f"a failed MathAdd produced output {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
