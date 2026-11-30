"""list-map-runs-one-per-page-returns-each-run-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-map-runs-one-per-page-returns-each-run-once"
GROUP = "pagination"
SERVICES = ["stepfunctions"]

_LABELS = ("Alpha", "Bravo", "Charlie")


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
    """Three Distributed Map states in a row, each over the same one-item list."""
    states = {}
    for i, label in enumerate(_LABELS):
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
        if i + 1 < len(_LABELS):
            states[label]["Next"] = _LABELS[i + 1]
        else:
            states[label]["End"] = True
    return json.dumps({"StartAt": _LABELS[0], "States": states})


def _role(ctx, iam, machine_name: str) -> str:
    """An execution role that may start this machine's child workflows."""
    role_name = ctx.unique_name("sim2real-lmr-page-")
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMapRuns with maxResults=1 hands out a fresh nextToken per page until the last, which has
    none, and the pages together hold each of the execution's three Map Runs exactly once.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListMapRuns.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lmr-page-")
    role_arn = _role(ctx, iam, name)
    # IAM exposes no signal that a new inline policy is in force; the execution retry covers the rest.
    time.sleep(15)  # fixed-wait: IAM propagation of the execution role's inline policy
    machine_arn = _create_machine(sfn, name, role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, machine_arn))

    exec_arn = _finish(ctx, sfn, machine_arn)

    deadline = time.monotonic() + 60
    while True:
        whole = sfn.list_map_runs(executionArn=exec_arn)
        if len(whole["mapRuns"]) >= 3 or time.monotonic() > deadline:
            break
        time.sleep(2)
    whole_arns = [r["mapRunArn"] for r in whole["mapRuns"]]
    assert len(whole_arns) == 3 and "nextToken" not in whole, (
        f"an unpaged list should hold all 3 Map Runs and no token; got {len(whole_arns)} "
        f"run(s), nextToken present={'nextToken' in whole}"
    )

    pages, tokens, token = [], [], None
    for _ in range(10):
        kwargs = {"executionArn": exec_arn, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_map_runs(**kwargs)
        pages.append([r["mapRunArn"] for r in page["mapRuns"]])
        assert all(r["executionArn"] == exec_arn for r in page["mapRuns"]), (
            f"page {len(pages)} lists a Map Run of another execution: {page['mapRuns']!r}"
        )
        token = page.get("nextToken")
        if not token:
            break
        tokens.append(token)
    assert not token, f"still issuing a nextToken after {len(pages)} pages of maxResults=1"

    sizes = [len(p) for p in pages]
    assert all(s <= 1 for s in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    walked = [arn for p in pages for arn in p]
    assert len(walked) == len(set(walked)), f"a Map Run repeats across pages: {walked!r}"
    assert sorted(walked) == sorted(whole_arns), (
        f"paging returned {len(walked)} run(s) that differ from the unpaged list of "
        f"{len(whole_arns)}; sizes {sizes!r}"
    )
    assert len(set(tokens)) == len(tokens), f"{len(tokens)} tokens issued, not all distinct"

    labels = sorted(arn.rsplit(":", 2)[-2].rsplit("/", 1)[-1] for arn in walked)
    assert labels == sorted(_LABELS), f"Map Run labels across pages were {labels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
