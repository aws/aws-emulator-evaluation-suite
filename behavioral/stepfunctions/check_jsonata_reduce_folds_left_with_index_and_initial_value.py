"""jsonata-reduce-folds-left-with-index-and-initial-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-reduce-folds-left-with-index-and-initial-value"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_FOLD = "Fold"
_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_MACHINE = {
    "QueryLanguage": "JSONata",
    "StartAt": _FOLD,
    "States": {
        _FOLD: {
            "Type": "Pass",
            "Output": {
                "total": "{% $reduce($states.input.nums, function($acc, $v) { $acc + $v }) %}",
                "weighted": (
                    "{% $reduce($states.input.nums, function($acc, $v, $i) { $acc + $v * $i }, 0) %}"
                ),
                "spelled": (
                    "{% $reduce($states.input.chars, function($acc, $v) { $acc & $v }, '>') %}"
                ),
                "lone": "{% $reduce($states.input.lone, function($acc, $v) { $acc * $v }) %}",
            },
            "End": True,
        }
    },
}
_FINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _safe_delete(fn, missing: str):
    """Run ``fn`` at cleanup; only the ``missing`` code counts as already gone."""

    def _call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return _call


def _remove_machine(sfn, arn: str, ctx) -> None:
    """Delete once no execution runs; done when describe misses it or reports DELETING."""
    # The execution list can trail DescribeExecution, so wait for it to show none running.
    settle = time.monotonic() + 20
    while True:
        busy = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if not busy:
            break
        if time.monotonic() > settle:
            raise AssertionError(f"{len(busy)} execution(s) still listed RUNNING at teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    limit = time.monotonic() + max(10.0, min(30.0, _time_left(ctx) - 10))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # A DELETING machine with every execution ended no longer uses its role.
        if status == "DELETING":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"state machine is {status!r} after its delete")
        time.sleep(2)


def _new_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine; a just-created role can be refused until IAM propagates it."""
    wait = 2.0
    tries = 0
    while True:
        tries += 1
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_MACHINE),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)


def _run_to_end(ctx, sfn, machine: str, doc: dict) -> dict:
    """Start an execution of ``doc`` and return DescribeExecution once it is terminal."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(doc))["executionArn"]
    cutoff = time.monotonic() + max(15.0, _time_left(ctx) - 30)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _FINAL:
            return desc
        if time.monotonic() > cutoff:
            raise AssertionError(f"execution is still {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $reduce folds an array left to right: from its first element with no initial
    value, from the initial value when given, with the element index as a third parameter.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-reduce-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe_delete(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _new_machine(sfn, ctx.unique_name("sim2real-reduce-"), role_arn)
    ctx.on_cleanup(lambda m=machine: _remove_machine(sfn, m, ctx))

    nums = [4, 11, 30, 52, 6]
    chars = ["w", "x", "y", "z"]
    lone = [13]
    desc = _run_to_end(ctx, sfn, machine, {"nums": nums, "chars": chars, "lone": lone})
    assert desc["status"] == "SUCCEEDED", (
        f"$reduce ended {desc['status']!r}, error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "total": sum(nums),
        "weighted": sum(i * v for i, v in enumerate(nums)),
        "spelled": ">" + "".join(chars),
        "lone": lone[0],
    }
    assert got == want, f"$reduce produced {got!r}, expected {want!r}"

    events = sfn.get_execution_history(executionArn=desc["executionArn"], maxResults=100)["events"]
    exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert [x["name"] for x in exited] == [_FOLD], f"Pass states exited: {exited!r}"
    assert json.loads(exited[0]["output"]) == want, (
        f"the state's exit output {exited[0]['output']!r} differs from {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
