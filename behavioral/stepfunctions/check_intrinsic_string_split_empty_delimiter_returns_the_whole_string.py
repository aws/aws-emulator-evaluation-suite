"""intrinsic-string-split-empty-delimiter-returns-the-whole-string."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-split-empty-delimiter-returns-the-whole-string"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# Output field -> (intrinsic, expected array) for the input document _INPUT below.
_CASES = {
    "emptyLiteral": ("States.StringSplit($.csv, '')", ["a,b"]),
    "emptyFromPath": ("States.StringSplit($.csv, $.nothing)", ["a,b"]),
    "emptyOnUnicode": ("States.StringSplit($.cjk, $.nothing)", ["東京,大阪"]),
    "comma": ("States.StringSplit($.csv, $.comma)", ["a", "b"]),
    "spaces": ("States.StringSplit($.padded, ' ')", ["a", "b"]),
    "everyCharIsDelimiter": ("States.StringSplit($.word, $.superset)", []),
}
_INPUT = {"csv": "a,b", "cjk": "東京,大阪", "nothing": "", "comma": ",",
          "padded": "  a  b ", "word": "abc", "superset": "xyzcab"}
_TRUST_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_DONE = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _not_found_ok(fn, *codes):
    """A cleanup for ``fn`` that raises on everything but the resource's own not-found codes."""

    def cleanup() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _window(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 25.0))


def _new_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-split-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST_POLICY,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_not_found_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _tear_down_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it reads DELETING or not found."""
    _not_found_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                  "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _window(ctx, 50.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after DeleteStateMachine")
        time.sleep(2)


def _split_machine(ctx, sfn, role_arn: str) -> str:
    params = {f"{field}.$": expr for field, (expr, _) in _CASES.items()}
    definition = json.dumps({"StartAt": "Split", "States": {
        "Split": {"Type": "Pass", "Parameters": params, "End": True}}})
    name = ctx.unique_name("sim2real-sfn-split-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            # The service can reject a fresh role until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _tear_down_machine(ctx, sfn, a))
        return arn
    raise AssertionError("state machine was never created")


def _stop_unfinished(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _await(ctx, sfn, machine: str, document: dict) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("split-"),
                              input=json.dumps(document))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_unfinished(sfn, a))
    deadline = time.monotonic() + _window(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after its wait")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.StringSplit with an empty delimiter, literal or from a path, returns the whole string
    as one element; a delimiter set holding every character of the string returns no element.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _split_machine(ctx, sfn, _new_role(ctx))
    done = _await(ctx, sfn, machine, _INPUT)
    assert done["status"] == "SUCCEEDED", (
        f"the splits must succeed, got {done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}")
    out = json.loads(done["output"])
    assert sorted(out) == sorted(_CASES), f"output fields were {sorted(out)!r}"
    for field, (expr, want) in _CASES.items():
        assert out[field] == want, f"{expr} on {_INPUT!r} must be {want!r}, got {out[field]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
