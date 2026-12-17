"""intrinsic-string-split-returns-string-tokens-for-typical-text."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-split-returns-string-tokens-for-typical-text"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_FINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_PROBE = "Split"


def _guarded(undo, *absent: str):
    """Run ``undo``; only the listed not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent:
                raise

    return call


def _budget(ctx, ceiling: float) -> float:
    remaining = ctx.time_left()
    return ceiling if remaining is None else max(40.0, min(ceiling, remaining - 40.0))


def _assumable_role(ctx) -> str:
    """A role only Step Functions may assume; Pass states reach no other service."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-spl-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _gone(ctx, sfn, machine: str, ceiling: float = 50.0) -> None:
    """Delete the machine, then read it until it is no longer found, so its role outlives it."""
    _guarded(lambda: sfn.delete_state_machine(stateMachineArn=machine),
             "StateMachineDoesNotExist")()
    limit = _budget(ctx, ceiling)
    stop = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=machine)
        except ClientError as err:
            if err.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still described {limit:.0f}s after deletion")
        time.sleep(2)


def _deploy(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-spl-")
    for attempt in range(9):
        try:
            machine = sfn.create_state_machine(
                name=name, roleArn=role_arn, type="STANDARD",
                definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as err:
            # A just-created role can take a few seconds before the service may assume it.
            if err.response["Error"]["Code"] != "AccessDeniedException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda m=machine: _gone(ctx, sfn, m))
    return machine


def _outcome(ctx, sfn, machine: str, document: dict) -> dict:
    """Start one execution and describe it once it reaches a final status."""
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(document))["executionArn"]
    limit = _budget(ctx, 90.0)
    stop = time.monotonic() + limit
    while True:
        seen = sfn.describe_execution(executionArn=execution)
        if seen["status"] in _FINAL:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {seen['status']!r} after {limit:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.StringSplit returns string tokens: numeric text stays a string, spaces around a
    delimiter are kept, and each delimiter character splits on its own.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _deploy(ctx, sfn, _assumable_role(ctx), {
        "StartAt": _PROBE,
        "States": {
            _PROBE: {
                "Type": "Pass",
                "Parameters": {"tokens.$": "States.StringSplit($.text, $.splitter)"},
                "ResultPath": "$.split",
                "Next": "Use",
            },
            "Use": {
                "Type": "Pass",
                "Parameters": {
                    "tokens.$": "$.split.tokens",
                    "count.$": "States.ArrayLength($.split.tokens)",
                    "second.$": "States.ArrayGetItem($.split.tokens, 1)",
                    "secondParsed.$": "States.StringToJson(States.ArrayGetItem($.split.tokens, 1))",
                },
                "End": True,
            },
        },
    })

    cases = (
        ("10,20,30", ",", ["10", "20", "30"], 20),
        ("7, 8 ,9", ",", ["7", " 8 ", "9"], 8),
        ("alpha.true+beta,gamma=delta", ".+,=", ["alpha", "true", "beta", "gamma", "delta"], True),
    )
    for text, splitter, want, parsed in cases:
        done = _outcome(ctx, sfn, machine, {"text": text, "splitter": splitter})
        assert done["status"] == "SUCCEEDED", (
            f"StringSplit({text!r}, {splitter!r}) ended {done['status']!r}: "
            f"error={done.get('error')!r} cause={done.get('cause')!r}"
        )
        out = json.loads(done["output"])
        assert out["tokens"] == want, (
            f"StringSplit({text!r}, {splitter!r}) gave {out['tokens']!r}, expected {want!r}"
        )
        assert all(isinstance(t, str) for t in out["tokens"]), (
            f"StringSplit({text!r}) returned a non-string token: {out['tokens']!r}"
        )
        assert out["count"] == len(want), (
            f"ArrayLength of the {text!r} tokens was {out['count']!r}, expected {len(want)}"
        )
        assert out["second"] == want[1], (
            f"ArrayGetItem(tokens, 1) of {text!r} was {out['second']!r}, expected {want[1]!r}"
        )
        assert out["secondParsed"] == parsed and type(out["secondParsed"]) is type(parsed), (
            f"StringToJson of the token {want[1]!r} gave {out['secondParsed']!r}, "
            f"expected {parsed!r}"
        )

    # A STANDARD machine is deleted asynchronously; the role is removed only once it is gone.
    _gone(ctx, sfn, machine, 240.0)
    try:
        sfn.start_execution(stateMachineArn=machine, input="{}")
    except ClientError as err:
        refused = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    else:
        raise AssertionError("StartExecution on the deleted state machine was accepted")
    assert refused == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"StartExecution on the deleted state machine answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
