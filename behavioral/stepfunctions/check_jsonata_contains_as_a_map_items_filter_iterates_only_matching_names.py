"""jsonata-contains-as-a-map-items-filter-iterates-only-matching-names."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-contains-as-a-map-items-filter-iterates-only-matching-names"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "EachCsv",
    "States": {
        "EachCsv": {
            "Type": "Map",
            "Items": "{% [$states.input.files[$contains($, '.csv')]] %}",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Label",
                "States": {
                    "Label": {
                        "Type": "Pass",
                        "Output": {
                            "file": "{% $states.input %}",
                            "stem": "{% $substringBefore($states.input, '.csv') %}",
                        },
                        "End": True,
                    }
                },
            },
            "End": True,
        }
    },
}


def _undo(fn, *gone_codes):
    """A cleanup callable: the named not-found codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _seconds(ctx, fallback: float) -> float:
    """How long a wait may run: what the runner leaves, at least 15 s."""
    left = ctx.time_left()
    return fallback if left is None else max(15.0, left - 10.0)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status} with {len(running)} running execution(s)")
        time.sleep(2)


def _machine(ctx, sfn, iam) -> str:
    """A STANDARD machine run by a fresh role that has no permissions of its own."""
    role = ctx.unique_name("sim2real-sfncont-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfncont-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            # poll-interval: a new role becomes assumable with no readable signal
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start one execution and read it until it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


def _iterations(sfn, run_arn: str) -> int:
    """How many Map iterations the execution history records as succeeded."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return sum(1 for page in pages for e in page["events"] if e["type"] == "MapIterationSucceeded")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$contains as the predicate of a Map Items filter keeps only the names holding '.csv',
    case-sensitively and anywhere in the name, and the Map runs one iteration per kept name.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-inline.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    arn = _machine(ctx, sfn, iam)

    files = ["jan.csv", "notes.json", "FEB.CSV", "mar.csv.bak", "csv", "apr_csv"]
    some = _execute(ctx, sfn, arn, {"files": files})
    assert some["status"] == "SUCCEEDED", (
        f"the filtered Map ended {some['status']!r}: {some.get('error')!r} {some.get('cause')!r}"
    )
    want = [{"file": "jan.csv", "stem": "jan"}, {"file": "mar.csv.bak", "stem": "mar"}]
    got = json.loads(some["output"])
    assert got == want, f"the Map over {files!r} returned {got!r}, expected {want!r}"
    ran = _iterations(sfn, some["executionArn"])
    assert ran == 2, f"history records {ran} succeeded iterations, expected 2"

    # When $contains matches nothing, the array constructor yields [] and the Map runs no iteration.
    none = _execute(ctx, sfn, arn, {"files": ["a.tsv", "b.CSV"]})
    assert none["status"] == "SUCCEEDED", (
        f"the Map with no match ended {none['status']!r}: {none.get('cause')!r}"
    )
    assert json.loads(none["output"]) == [], f"no match gave {none['output']!r}, expected []"
    idle = _iterations(sfn, none["executionArn"])
    assert idle == 0, f"history records {idle} iterations for an empty item list, expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
