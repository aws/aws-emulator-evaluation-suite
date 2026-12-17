"""retry-backoffrate-string-rejected-numeric-has-no-ceiling."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-backoffrate-string-rejected-numeric-has-no-ceiling"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_ERROR = "Backoff.Probe"
_MAX_ATTEMPTS = 2
_INTEGER_RATE = 2
_HUGE_RATE = 1e10
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _definition(rate) -> str:
    """A failing Parallel branch retried under ``rate``, then a catch-all retrier holding a huge rate."""
    retriers = [
        {"ErrorEquals": [_ERROR], "IntervalSeconds": 1, "MaxAttempts": _MAX_ATTEMPTS, "BackoffRate": rate},
        {"ErrorEquals": ["States.ALL"], "IntervalSeconds": 1, "MaxAttempts": 1, "BackoffRate": _HUGE_RATE},
    ]
    branch = {"StartAt": "Boom", "States": {"Boom": {"Type": "Fail", "Error": _ERROR}}}
    return json.dumps({"StartAt": "Fanout", "States": {
        "Fanout": {"Type": "Parallel", "Branches": [branch], "Retry": retriers, "End": True}}})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 20.0)))


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until describe reports it DELETING or gone, so the role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    until = _deadline(ctx, 60.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > until:
            raise AssertionError(f"the state machine was still {status!r} after its delete")
        time.sleep(2)


def _create(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, backing off only while the fresh role is not yet assumable."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _drop_machine(ctx, sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _refusal(ctx, sfn, name: str, definition: str, role_arn: str):
    """The (code, message) CreateStateMachine refuses with; an acceptance is cleaned up and raised."""
    try:
        arn = _create(ctx, sfn, name, definition, role_arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateStateMachine accepted BackoffRate as a string and made {arn!r}")


def _finish(ctx, sfn, execution_arn: str) -> dict:
    until = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > until:
            raise AssertionError("the execution was still RUNNING when the wait ran out")
        time.sleep(2)


def _branch_failures(sfn, execution_arn: str) -> list:
    """When each attempt's Fail state was entered, oldest first."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    events = [e for page in pages for e in page["events"]]
    return [e["timestamp"] for e in sorted(events, key=lambda e: e["id"]) if e["type"] == "FailStateEntered"]


def _own_names(sfn) -> set:
    pages = sfn.get_paginator("list_state_machines").paginate()
    return {m["name"] for page in pages for m in page["stateMachines"]}


# timing:real-time — workflow: 3 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A retrier's BackoffRate must be a JSON number: the string "2.0" is refused by CreateStateMachine,
    while a definition holding an integer rate and a rate of 1e10 is accepted and stored as sent, and the
    integer rate retries MaxAttempts times; the 1e10 rate is graded only through the stored definition.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-backoff-")[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    accepted = _create(ctx, sfn, ctx.unique_name("sim2real-backoff-int-"), _definition(_INTEGER_RATE), role_arn)
    desc = sfn.describe_state_machine(stateMachineArn=accepted)
    rates = [r.get("BackoffRate") for r in json.loads(desc["definition"])["States"]["Fanout"]["Retry"]]
    assert (desc["status"], rates) == ("ACTIVE", [_INTEGER_RATE, _HUGE_RATE]), (
        f"an integer rate and a rate of {_HUGE_RATE!r} must be stored on an ACTIVE machine; "
        f"got status={desc['status']!r} rates={rates!r}")

    execution = sfn.start_execution(stateMachineArn=accepted, input="{}")["executionArn"]
    final = _finish(ctx, sfn, execution)
    assert (final["status"], final.get("error")) == ("FAILED", _ERROR), (
        f"the exhausted retrier must fail the run with {_ERROR!r}; got "
        f"status={final['status']!r} error={final.get('error')!r}")
    failures = _branch_failures(sfn, execution)
    assert len(failures) == _MAX_ATTEMPTS + 1, (
        f"an integer BackoffRate must retry MaxAttempts={_MAX_ATTEMPTS} times, {_MAX_ATTEMPTS + 1} runs "
        f"in all; history shows {len(failures)} Fail state entries")

    refused_name = ctx.unique_name("sim2real-backoff-str-")
    got = _refusal(ctx, sfn, refused_name, _definition("2.0"), role_arn)
    want = ("InvalidDefinition",
            "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: "
            "Expected numeric value at /States/Fanout/Retry[0]/BackoffRate'")
    assert got == want, f"BackoffRate '2.0' must be refused as {want!r}; got {got!r}"
    names = _own_names(sfn)
    assert refused_name not in names, "the refused definition must leave no state machine behind"

    again = _create(ctx, sfn, refused_name, _definition(2.0), role_arn)
    assert sfn.describe_state_machine(stateMachineArn=again)["status"] == "ACTIVE", (
        "the same name with the number 2.0 must then be created ACTIVE")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
