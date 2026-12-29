"""update-state-machine-retry-intervalseconds-past-ceiling-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-state-machine-retry-intervalseconds-past-ceiling-rejected"
GROUP = "definition-validation"
SERVICES = ["stepfunctions"]

_TAGGED = [{"key": "sim2real", "value": CHECK}]
_CEILING = 99999999
_WHERE = "/States/Settle/Retry[0]/IntervalSeconds"


def _with_interval(seconds: int) -> str:
    return json.dumps({
        "StartAt": "Settle",
        "States": {"Settle": {
            "Type": "Parallel",
            "Branches": [{"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}}],
            "Retry": [{"ErrorEquals": ["Settle.Retryable"], "IntervalSeconds": seconds,
                       "MaxAttempts": 1}],
            "End": True,
        }},
    })


def _refusal_of(call):
    """(code, message) of the ClientError ``call`` raises; succeeding is a failure of its own."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _tolerate_gone(undo, *gone: str):
    def invoke() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return invoke


def _drop_machine(sfn, arn: str) -> None:
    """Delete, then read until it is DELETING or gone, so its role is deleted after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # An idle machine reads DELETING once the delete is accepted, then disappears later.
        if state == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{arn!r} still '{state}' 60 s after DeleteStateMachine")
        time.sleep(2)


def _service_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-update-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole gave back an ARN not of a role's form (length {len(arn)})"
    )
    return arn


def _create_once_assumable(sfn, **kwargs) -> str:
    """Retries only the AccessDeniedException a role answers before it has propagated."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(**kwargs)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the role did not propagate")


def _stored_interval(sfn, arn: str):
    desc = sfn.describe_state_machine(stateMachineArn=arn)
    retrier = json.loads(desc["definition"])["States"]["Settle"]["Retry"][0]
    return retrier["IntervalSeconds"], desc.get("revisionId")


def _read_revision(ctx, sfn, arn: str, revision: str):
    """Read until the machine reports ``revision``; an update reaches readers eventually."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        interval, seen = _stored_interval(sfn, arn)
        if seen == revision or time.monotonic() > deadline:
            return interval, seen
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateStateMachine refuses a retrier IntervalSeconds one past 99999999 with
    InvalidDefinition and keeps the stored definition and revision; the ceiling itself updates.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_arn = _service_role(ctx, iam)

    machine_name = ctx.unique_name("sim2real-interval-update-")
    machine = _create_once_assumable(
        sfn, name=machine_name, definition=_with_interval(2),
        roleArn=role_arn, type="STANDARD", tags=_TAGGED)
    ctx.on_cleanup(_tolerate_gone(lambda a=machine: _drop_machine(sfn, a),
                                  "StateMachineDoesNotExist"))
    assert re.fullmatch(rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
                        rf"{re.escape(machine_name)}", machine), (
        f"CreateStateMachine gave back an ARN not of a state machine's form (length {len(machine)})"
    )
    before, revision_before = _stored_interval(sfn, machine)
    assert before == 2, f"the created machine stores IntervalSeconds {before!r}, not 2"
    # revisionId is optional in DescribeStateMachine; a machine never updated may omit it.
    assert revision_before is None or (isinstance(revision_before, str) and revision_before), (
        f"DescribeStateMachine's revisionId should be absent or a non-empty string; got "
        f"{type(revision_before)}"
    )

    verdict = sfn.validate_state_machine_definition(
        definition=_with_interval(_CEILING + 1), type="STANDARD")
    assert (verdict["result"], verdict["diagnostics"]) == ("FAIL", [{
        "severity": "ERROR", "code": "SCHEMA_VALIDATION_FAILED",
        "message": f"Maximum value is {_CEILING}", "location": _WHERE}]), (
        f"validation of IntervalSeconds {_CEILING + 1} answered {verdict['result']!r} "
        f"{verdict['diagnostics']!r}"
    )

    got = _refusal_of(lambda: sfn.update_state_machine(
        stateMachineArn=machine, definition=_with_interval(_CEILING + 1)))
    assert got == ("InvalidDefinition", "Invalid State Machine Definition: "
                   f"'SCHEMA_VALIDATION_FAILED: Maximum value is {_CEILING} at {_WHERE}'"), (
        f"UpdateStateMachine with IntervalSeconds {_CEILING + 1} answered {got!r}"
    )
    after_refusal, revision_after_refusal = _stored_interval(sfn, machine)
    assert (after_refusal, revision_after_refusal) == (before, revision_before), (
        f"the refused update changed the machine: IntervalSeconds {after_refusal!r}, "
        f"revision changed {revision_after_refusal != revision_before}"
    )

    updated = sfn.update_state_machine(stateMachineArn=machine, definition=_with_interval(_CEILING))
    assert isinstance(updated.get("revisionId"), str) and updated["revisionId"], (
        "UpdateStateMachine should return a non-empty revisionId; got "
        f"{type(updated.get('revisionId'))}"
    )
    after_update, revision_after_update = _read_revision(ctx, sfn, machine, updated["revisionId"])
    assert after_update == _CEILING, (
        f"the update at the ceiling should store IntervalSeconds {_CEILING}; got {after_update!r}"
    )
    assert revision_after_update == updated["revisionId"] != revision_before, (
        "the accepted update should give the machine the new revision it returned, distinct "
        f"from the original; same as returned {revision_after_update == updated['revisionId']}, "
        f"same as original {revision_after_update == revision_before}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
