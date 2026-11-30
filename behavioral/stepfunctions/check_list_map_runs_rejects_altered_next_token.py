"""list-map-runs-rejects-altered-next-token."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-map-runs-rejects-altered-next-token"
GROUP = "pagination"
SERVICES = ["stepfunctions"]

_STAGES = ("North", "South")


def _gone(fn, *codes: str):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _definition() -> str:
    """Two Distributed Map states in a row, each over the same one-item list."""
    states = {}
    for i, label in enumerate(_STAGES):
        states[label] = {
            "Type": "Map",
            "Label": label,
            "ItemsPath": "$.items",
            "ResultPath": None,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": f"Echo{label}",
                "States": {f"Echo{label}": {"Type": "Pass", "End": True}},
            },
        }
        if i + 1 < len(_STAGES):
            states[label]["Next"] = _STAGES[i + 1]
        else:
            states[label]["End"] = True
    return json.dumps({"StartAt": _STAGES[0], "States": states})


def _role(ctx, iam, machine_name: str) -> str:
    """An execution role that may start this machine's child workflows."""
    role_name = ctx.unique_name("sim2real-lmr-alter-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    base = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{base}:stateMachine:{machine_name}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{base}:execution:{machine_name}:*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="children",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="children"), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and wait until it is gone or reported DELETING; its executions are
    terminal by then, so nothing assumes its role afterwards."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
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
            raise AssertionError(f"state machine still {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _halt(sfn, arn: str) -> None:
    """Stop the execution if it is still running and wait until it is terminal or gone."""
    deadline = time.monotonic() + 40
    while True:
        try:
            if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
                return
            sfn.stop_execution(executionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 40 s after StopExecution")
        time.sleep(2)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str) -> str:
    """Run one execution to a terminal state; retry a few times while the role's policy propagates."""
    last = None
    for _ in range(4):
        arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=ctx.unique_name("run-"),
            input=json.dumps({"items": ["only"]}),
        )["executionArn"]
        ctx.on_cleanup(lambda a=arn: _halt(sfn, a))
        budget = min(180.0, max(30.0, (ctx.time_left() or 300.0) - 60.0))
        deadline = time.monotonic() + budget
        while True:
            last = sfn.describe_execution(executionArn=arn)
            if last["status"] != "RUNNING":
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"execution still RUNNING after {budget:.0f} s")
            time.sleep(2)
        if last["status"] == "SUCCEEDED":
            return arn
        time.sleep(2)
    raise AssertionError(f"no execution succeeded; last ended {last['status']!r}: {last.get('error')!r}")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


def _settled(sfn, exec_arn: str) -> set:
    """The execution's Map Run ARNs, polled until both stages are listed."""
    deadline = time.monotonic() + 60
    while True:
        arns = {r["mapRunArn"] for r in sfn.list_map_runs(executionArn=exec_arn)["mapRuns"]}
        if len(arns) >= len(_STAGES) or time.monotonic() > deadline:
            return arns
        time.sleep(2)


def _two_pages(sfn, exec_arn: str):
    """First page of maxResults=1, its token, and the page that token leads to."""
    first = sfn.list_map_runs(executionArn=exec_arn, maxResults=1)
    token = first.get("nextToken")
    assert token, f"a one-item page of a two-run execution carried no nextToken: {first!r}"
    second = sfn.list_map_runs(executionArn=exec_arn, maxResults=1, nextToken=token)
    return [r["mapRunArn"] for r in first["mapRuns"]], token, [r["mapRunArn"] for r in second["mapRuns"]]


def _altered(token: str) -> str:
    """The same token with its last decoded byte changed, so its shape stays well formed."""
    raw = bytearray(base64.b64decode(token))
    raw[-1] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMapRuns refuses a well-formed nextToken it never issued (one byte of an issued token
    changed) with InvalidToken, and the issued token still leads to the second Map Run after it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListMapRuns.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lmr-alter-")
    role_arn = _role(ctx, iam, name)
    # IAM exposes no signal that a new inline policy is in force; the execution retry covers the rest.
    time.sleep(15)  # fixed-wait: IAM propagation of the execution role's inline policy
    machine_arn = _create_machine(sfn, name, role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, machine_arn))

    exec_arn = _finish(ctx, sfn, machine_arn)
    runs = _settled(sfn, exec_arn)
    assert len(runs) == 2, f"the execution should list 2 Map Runs, listed {len(runs)}"

    first, token, second = _two_pages(sfn, exec_arn)
    assert len(first) == 1 and len(second) == 1 and set(first + second) == runs, (
        f"the issued token should page to the other run; pages held {len(first)} and "
        f"{len(second)} run(s), covering both: {set(first + second) == runs}"
    )

    forged = _altered(token)
    assert forged != token and len(forged) == len(token), "altering one byte kept the token unchanged"
    got = _refusal(lambda: sfn.list_map_runs(executionArn=exec_arn, maxResults=1, nextToken=forged))
    assert got == ("InvalidToken", "Invalid Token: 'Invalid token'"), f"an altered nextToken gave {got!r}"

    again = sfn.list_map_runs(executionArn=exec_arn, maxResults=1, nextToken=token)
    assert [r["mapRunArn"] for r in again["mapRuns"]] == second, (
        f"after the refusal the issued token led to {len(again['mapRuns'])} run(s), "
        "not the second page it led to before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
