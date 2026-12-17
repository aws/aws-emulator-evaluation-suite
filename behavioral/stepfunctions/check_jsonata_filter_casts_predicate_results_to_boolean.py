"""jsonata-filter-casts-predicate-results-to-boolean."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-filter-casts-predicate-results-to-boolean"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
# A deleted STANDARD machine can stay listed for minutes; the role it runs as must outlive it.
_DELETE_WAIT_S = 360.0
_INPUT = {
    "numbers": [0, 3, -2, 0.5, 0],
    "texts": ["", "ok", "üß", " "],
    "mixed": [None, False, {}, [], "0", {"k": 0}, True],
    "falsy": [0, "", None, False],
}
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Sift",
    "States": {
        "Sift": {
            "Type": "Pass",
            "Output": {
                "numbers": "{% [$filter($states.input.numbers, function($v) { $v })] %}",
                "texts": "{% [$filter($states.input.texts, function($v) { $v })] %}",
                "mixed": "{% [$filter($states.input.mixed, function($v) { $v })] %}",
                "anyFalsyKept": "{% $exists($filter($states.input.falsy, function($v) { $v })) %}",
                "lastByArray": (
                    "{% $filter($states.input.numbers, "
                    "function($v, $i, $a) { $i = $count($a) - 1 }) %}"
                ),
            },
            "End": True,
        },
    },
}


def _truthy(value) -> bool:
    """JSONata's documented boolean cast of a predicate result."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value != ""
    if isinstance(value, dict):
        return len(value) > 0
    if isinstance(value, list):
        return any(_truthy(v) for v in value)
    raise AssertionError(f"no boolean cast for {value!r}")


def _swallow(undo, *gone_codes: str):
    """Run ``undo`` in cleanup; only the resource's own not-found codes are taken as gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 20.0))


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone so the role it runs as outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    limit = _bounded(ctx, _DELETE_WAIT_S)
    deadline = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still listed {limit:.0f}s after DeleteStateMachine")
        time.sleep(2)


def _settle(ctx, sfn, execution_arn: str) -> dict:
    """DescribeExecution polled until the run is in a terminal status."""
    limit = _bounded(ctx, 120.0)
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {limit:.0f}s")
        time.sleep(1)


def _stop_if_running(ctx, sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)
    _settle(ctx, sfn, execution_arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $filter casts a non-boolean predicate result to boolean: 0, "", null, false, {} and []
    drop an element, any other number, string or object keeps it, and the third argument is the array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-sift-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfn-sift-")
    # A role IAM just created may not be assumable by Step Functions for a few seconds.
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine(ctx, sfn, a))

    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("sift-"), input=json.dumps(_INPUT),
    )["executionArn"]
    ctx.on_cleanup(lambda a=execution_arn: _stop_if_running(ctx, sfn, a))

    desc = _settle(ctx, sfn, execution_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the Pass state must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    expected = {
        "numbers": [v for v in _INPUT["numbers"] if _truthy(v)],
        "texts": [v for v in _INPUT["texts"] if _truthy(v)],
        "mixed": [v for v in _INPUT["mixed"] if _truthy(v)],
        "anyFalsyKept": any(_truthy(v) for v in _INPUT["falsy"]),
        "lastByArray": _INPUT["numbers"][-1],
    }
    for key in ("numbers", "texts", "mixed"):
        assert out.get(key) == expected[key], (
            f"$filter over {key} with an identity predicate must keep {expected[key]!r}, "
            f"got {out.get(key)!r}"
        )
    assert out.get("anyFalsyKept") is False, (
        f"0, '', null and false all cast to false, so $filter must match nothing; "
        f"$exists gave {out.get('anyFalsyKept')!r}"
    )
    assert out.get("lastByArray") == expected["lastByArray"] and type(out.get("lastByArray")) is int, (
        f"the third predicate argument is the whole array, so the last element "
        f"{expected['lastByArray']!r} must be the lone match, got {out.get('lastByArray')!r}"
    )

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    exits = [e["stateExitedEventDetails"] for page in pages for e in page["events"]
             if "stateExitedEventDetails" in e]
    assert [x["name"] for x in exits] == ["Sift"], (
        f"only the Sift state may run and exit; exited {[x['name'] for x in exits]!r}"
    )
    assert json.loads(exits[0]["output"]) == out, (
        f"the state's exit output must be the execution output, history had {exits[0]['output']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
