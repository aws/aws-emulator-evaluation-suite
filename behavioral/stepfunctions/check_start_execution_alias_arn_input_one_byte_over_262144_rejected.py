"""start-execution-alias-arn-input-one-byte-over-262144-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-alias-arn-input-one-byte-over-262144-rejected"
GROUP = "input-limits"
SERVICES = ["stepfunctions"]

_LIMIT = 262144
_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_TOO_BIG = (
    "1 validation error detected: Value at 'input' failed to satisfy constraint: "
    "Member must have size less than or equal to 262144 bytes in UTF-8 encoding"
)


def _revision(tag: str) -> str:
    """A one-state workflow whose output names its revision and echoes the input's label."""
    return json.dumps({
        "StartAt": "Stamp",
        "States": {
            "Stamp": {
                "Type": "Pass",
                "Parameters": {"revision": tag, "label.$": "$.label"},
                "End": True,
            }
        },
    })


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Through an alias ARN, StartExecution runs a 262144-byte input on the version the alias
    names, not the latest revision, and refuses 262145 bytes via the alias or version, starting none.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-state-machine-alias.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    role = _assumable_role(ctx)

    machine, first = _machine_with_first_version(ctx, sfn, role)
    second = sfn.update_state_machine(
        stateMachineArn=machine, definition=_revision("second"), publish=True
    )["stateMachineVersionArn"]
    assert second != first, "publishing the update returned the first version's ARN again"

    alias = sfn.create_state_machine_alias(
        name=ctx.unique_name("sim2real-pin-"),
        routingConfiguration=[{"stateMachineVersionArn": first, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_ignoring(
        lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias), "ResourceNotFound"
    ))

    fits = _sized("fits", _LIMIT)
    spills = _sized("spills", _LIMIT + 1)
    assert len(fits.encode("utf-8")) == _LIMIT, (
        f"the fitting input is {len(fits.encode('utf-8'))!r} bytes, expected {_LIMIT!r}"
    )
    assert len(spills.encode("utf-8")) == _LIMIT + 1, (
        f"the oversized input is {len(spills.encode('utf-8'))!r} bytes, expected {_LIMIT + 1!r}"
    )

    started = sfn.start_execution(
        stateMachineArn=alias, name=ctx.unique_name("sim2real-fits-"), input=fits
    )["executionArn"]
    ctx.on_cleanup(lambda arn=started: _stop_and_settle(sfn, arn))
    ended = _until_done(ctx, sfn, started)
    assert ended["status"] == "SUCCEEDED", (
        f"the {_LIMIT!r}-byte execution through the alias ended {ended['status']!r}: "
        f"{ended.get('error')!r} {ended.get('cause')!r}"
    )
    assert json.loads(ended["output"]) == {"revision": "first", "label": "fits"}, (
        f"the alias execution produced {ended['output']!r}; the alias names the first version"
    )
    assert ended.get("stateMachineAliasArn") == alias, (
        "DescribeExecution does not attribute the execution to the alias it was started through"
    )
    assert ended.get("stateMachineVersionArn") == first, (
        "DescribeExecution attributes the execution to a version other than the alias's target"
    )
    assert ended["input"] == fits, (
        f"the stored input is {len(ended['input'].encode('utf-8'))!r} bytes and differs from "
        f"the {_LIMIT!r} bytes sent"
    )

    for via, target in (("alias", alias), ("version", first)):
        got = _refused(sfn, lambda t=target: sfn.start_execution(
            stateMachineArn=t, name=ctx.unique_name("sim2real-spills-"), input=spills
        ))
        assert got == ("ValidationException", _TOO_BIG), (
            f"a {_LIMIT + 1!r}-byte input through the {via} ARN got {got!r}, expected "
            f"ValidationException {_TOO_BIG!r}"
        )

    for via, target in (("alias", alias), ("version", first)):
        listed = _listing_with(sfn, target, started)
        assert listed == {started}, (
            f"the {via} lists {len(listed)!r} execution(s); only the fitting one may exist "
            f"(it is listed: {started in listed!r})"
        )


def _sized(label: str, size: int) -> str:
    """A compact JSON object carrying ``label`` and padding to exactly ``size`` UTF-8 bytes."""
    shell = {"label": label, "pad": ""}
    gap = size - len(json.dumps(shell, separators=(",", ":")).encode("utf-8"))
    shell["pad"] = "q" * gap
    return json.dumps(shell, separators=(",", ":"))


def _refused(sfn, call):
    """(code, message) the call is refused with; an accepted start is stopped, then reported."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _stop_and_settle(sfn, accepted["executionArn"])
    raise AssertionError(f"StartExecution accepted {_LIMIT + 1!r} bytes of input")


def _listing_with(sfn, target: str, expected: str) -> set:
    """Executions listed under ``target``, read again until ``expected`` shows up or 30 s pass."""
    give_up = time.monotonic() + 30
    while True:
        arns = {
            e["executionArn"]
            for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=target)
            for e in page["executions"]
        }
        if expected in arns or time.monotonic() > give_up:
            return arns
        time.sleep(1)


def _assumable_role(ctx) -> str:
    """A role Step Functions can assume, with no permissions: Pass states call nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-alias-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real execution role for an alias input-size workflow",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _machine_with_first_version(ctx, sfn, role: str):
    """Create the Standard state machine and publish its first version in the same call."""
    name = ctx.unique_name("sim2real-sm-alias-")
    for attempt in range(8):
        try:
            made = sfn.create_state_machine(
                name=name,
                definition=_revision("first"),
                roleArn=role,
                type="STANDARD",
                publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # A new role is not assumable until IAM propagates it; nothing reports that.
            time.sleep(min(2 ** attempt, 16))
            continue
        arn = made["stateMachineArn"]
        ctx.on_cleanup(lambda a=arn: _delete_machine(sfn, a))
        return arn, made["stateMachineVersionArn"]
    raise AssertionError("CreateStateMachine refused the new role on every attempt")


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and read until it is gone, so the role is removed after it."""
    _ignoring(lambda: sfn.delete_state_machine(stateMachineArn=arn),
              "StateMachineDoesNotExist")()
    give_up = time.monotonic() + 300
    pause = 1.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError("the state machine still described 300 s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _stop_and_settle(sfn, arn: str) -> None:
    """Stop the execution if it still runs and read until it reports a terminal status."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Teardown", cause="check complete")
    give_up = time.monotonic() + 30
    while sfn.describe_execution(executionArn=arn)["status"] not in _DONE:
        if time.monotonic() > give_up:
            raise AssertionError("the execution was not terminal 30 s after StopExecution")
        time.sleep(1)


def _until_done(ctx, sfn, arn: str) -> dict:
    give_up = time.monotonic() + min(90.0, (ctx.time_left() or 900.0) - 30)
    while True:
        seen = sfn.describe_execution(executionArn=arn)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"the execution was still {seen['status']!r} at its deadline")
        time.sleep(1)


def _ignoring(undo, *gone: str):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def attempt() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return attempt


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
