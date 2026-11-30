"""jsonata-sort-mixed-type-array-rejected-while-typical-sorts-succeed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-sort-mixed-type-array-rejected-while-typical-sorts-succeed"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_EVAL_ERROR = "States.QueryEvaluationError"

# The sort runs inside a Parallel branch so its evaluation error reaches a Catch.
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Ordering",
    "States": {
        "Ordering": {
            "Type": "Parallel",
            "Branches": [
                {
                    "StartAt": "SortValues",
                    "States": {
                        "SortValues": {
                            "Type": "Pass",
                            "Output": {
                                "ascending": "{% $sort($states.input.values) %}",
                                "descending": (
                                    "{% $sort($states.input.values, "
                                    "function($l, $r) { $l < $r }) %}"
                                ),
                            },
                            "End": True,
                        }
                    },
                }
            ],
            "Output": {"outcome": "sorted", "result": "{% $states.result[0] %}"},
            "Catch": [{"ErrorEquals": [_EVAL_ERROR], "Next": "Refused"}],
            "End": True,
        },
        "Refused": {
            "Type": "Pass",
            "Output": {"outcome": "refused", "error": "{% $states.input.Error %}"},
            "End": True,
        },
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """A cleanup for ``undo`` that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _drop_machine(sfn, arn, budget_s):
    """Delete the machine; poll until gone or idle in DELETING before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # A DELETING machine whose executions have all completed runs nothing as its role.
        running = sfn.list_executions(
            stateMachineArn=arn, statusFilter="RUNNING", maxResults=1
        )["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine remained {budget_s:.0f}s after its delete")
        time.sleep(2)


def _stop_live(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sfn, machine, values):
    """Run one execution over ``values`` to a terminal status and return its describe."""
    arn = sfn.start_execution(
        stateMachineArn=machine,
        name=ctx.unique_name("sim2real-sortfn-run-"),
        input=json.dumps({"values": values}),
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop_live(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution over {values!r} still RUNNING at its deadline")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"execution over {values!r} ended {desc['status']!r}: error {desc.get('error')!r}"
    )
    return desc


def _entered_states(sfn, arn):
    names, token = [], None
    while True:
        page = sfn.get_execution_history(
            executionArn=arn, maxResults=200, **({"nextToken": token} if token else {})
        )
        names += [e["stateEnteredEventDetails"]["name"] for e in page["events"]
                  if "stateEnteredEventDetails" in e]
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $sort orders numbers numerically, strings by code point and honours a comparator,
    but refuses an array mixing numbers and strings with a catchable States.QueryEvaluationError.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sortfn-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real role for a Parallel and Pass state machine",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # The just-created role can be refused until IAM propagates it; that code alone is retried.
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sortfn-"),
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(
        _teardown(
            lambda arn=machine: _drop_machine(sfn, arn, max(10.0, _time_left(ctx) - 20)),
            "StateMachineDoesNotExist",
        )
    )

    numbers = json.loads(_execute(ctx, sfn, machine, [3, 10, 1, 2])["output"])
    assert numbers == {
        "outcome": "sorted",
        "result": {"ascending": [1, 2, 3, 10], "descending": [10, 3, 2, 1]},
    }, f"sorting the numbers [3, 10, 1, 2] gave {numbers!r}; numeric order puts 10 last"

    words = json.loads(_execute(ctx, sfn, machine, ["pear", "Apple", "banana"])["output"])
    assert words == {
        "outcome": "sorted",
        "result": {
            "ascending": ["Apple", "banana", "pear"],
            "descending": ["pear", "banana", "Apple"],
        },
    }, f"sorting ['pear', 'Apple', 'banana'] gave {words!r}; code point order puts 'Apple' first"

    mixed_desc = _execute(ctx, sfn, machine, [3, "two", 1])
    mixed = json.loads(mixed_desc["output"])
    assert mixed == {"outcome": "refused", "error": _EVAL_ERROR}, (
        f"sorting the mixed array [3, 'two', 1] gave {mixed!r}; expected the Catch to receive "
        f"{_EVAL_ERROR!r} and no sorted result"
    )
    entered = _entered_states(sfn, mixed_desc["executionArn"])
    assert "Refused" in entered and entered.count("SortValues") == 1, (
        f"states entered for the mixed array were {entered!r}; expected SortValues once, "
        "then Refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
