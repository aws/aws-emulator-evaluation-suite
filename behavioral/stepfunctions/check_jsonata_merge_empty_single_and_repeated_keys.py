"""jsonata-merge-empty-single-and-repeated-keys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-merge-empty-single-and-repeated-keys"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
# A deleted STANDARD machine reads DELETING for a while; its role must outlive it.
_DELETE_WAIT_S = 360.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float, margin: float = 30.0) -> float:
    """A wait bounded by what the runner still allows, never below a 10 s floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - margin))


def _gone(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read until it no longer exists, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, definition: dict) -> str:
    """A STANDARD machine of the check's own, run by a role with no permissions at all."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-merge-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-merge-")
    # A new role can be refused for a few seconds until it may be assumed.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _gone(sfn, a, _wait_s(ctx, _DELETE_WAIT_S, 5.0)))
    return arn


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """DescribeExecution once the execution reaches a terminal status."""
    budget = _wait_s(ctx, 120.0)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {budget:.0f}s")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $merge yields {} for an empty array, the object itself for one object, and for many
    a shallow union whose repeated keys take the last value, with non-ASCII keys intact.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    parts = [
        {"a": 1, "nested": {"p": 1}, "shared": "first"},
        {"shared": "second", "ü": "naïve"},
        {"nested": {"q": 2}, "日本": "語", "shared": "third"},
    ]
    payload = {"parts": parts, "single": [{"list": [1, 2], "empty": {}}], "none": [],
               "bare": {"only": True}}
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Merge",
        "States": {
            "Merge": {
                "Type": "Pass",
                "Output": {
                    "many": "{% $merge($states.input.parts) %}",
                    "single": "{% $merge($states.input.single) %}",
                    "none": "{% $merge($states.input.none) %}",
                    "bare": "{% $merge($states.input.bare) %}",
                    "keys": "{% $count($keys($merge($states.input.parts))) %}",
                },
                "Next": "Read",
            },
            "Read": {
                "Type": "Pass",
                "Output": {
                    "nested": "{% $states.input.many.nested %}",
                    "shared": "{% $states.input.many.shared %}",
                    "all": "{% $states.input %}",
                },
                "End": True,
            },
        },
    }
    sm_arn = _machine(ctx, sfn, definition)

    started = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("merge-"), input=json.dumps(payload),
    )
    execution_arn = started["executionArn"]
    ctx.on_cleanup(lambda a=execution_arn: _finish(ctx, sfn, a))
    desc = _finish(ctx, sfn, execution_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"every $merge must evaluate, got {desc['status']!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert "all" in out, f"the output must carry the merged results, got keys {sorted(out)!r}"
    merged = out["all"]

    union: dict = {}
    for part in parts:
        union.update(part)
    assert merged.get("many") == union, (
        f"$merge of three objects must be their shallow union {union!r}, got {merged.get('many')!r}"
    )
    assert out.get("shared") == "third", (
        f"a key present in every object must take the last value 'third', got {out.get('shared')!r}"
    )
    assert out.get("nested") == {"q": 2}, (
        f"$merge is shallow, so the later 'nested' object replaces the earlier one whole; "
        f"got {out.get('nested')!r}"
    )
    assert merged.get("keys") == len(union), (
        f"the merged object must hold {len(union)} distinct keys, got {merged.get('keys')!r}"
    )
    assert merged.get("single") == payload["single"][0], (
        f"$merge of a one-element array must equal that element, got {merged.get('single')!r}"
    )
    assert merged.get("none") == {}, (
        f"$merge of an empty array must be an empty object, got {merged.get('none')!r}"
    )
    assert merged.get("bare") == payload["bare"], (
        f"$merge of a lone object must equal that object, got {merged.get('bare')!r}"
    )

    events = _history(sfn, execution_arn)
    exits = [e["stateExitedEventDetails"] for e in events if "stateExitedEventDetails" in e]
    first = [json.loads(d["output"]) for d in exits if d["name"] == "Merge"]
    assert first == [merged], (
        f"the history must record the Merge state's output once, as the result read it; got {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
