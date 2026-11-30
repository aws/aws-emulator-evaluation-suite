"""parallel-catches-distributed-map-tolerated-failure-threshold-from-branch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-catches-distributed-map-tolerated-failure-threshold-from-branch"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_THRESHOLD = "States.ExceedToleratedFailureThreshold"
_ROWS = [{"sku": "s-1", "ok": True}, {"sku": "s-2", "ok": False}, {"sku": "s-3", "ok": True}]


def _definition() -> dict:
    inventory = {
        "StartAt": "Count",
        "States": {"Count": {
            "Type": "Map",
            "ItemsPath": "$.rows",
            "ToleratedFailureCountPath": "$.allowed",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": "Check",
                "States": {
                    "Check": {"Type": "Choice",
                              "Choices": [{"Variable": "$.ok", "BooleanEquals": False,
                                           "Next": "Reject"}],
                              "Default": "Accept"},
                    "Reject": {"Type": "Fail", "Error": "Stock.Mismatch", "Cause": "bad row"},
                    "Accept": {"Type": "Pass", "Parameters": {"counted.$": "$.sku"},
                               "End": True},
                },
            },
            "End": True,
        }},
    }
    return {
        "StartAt": "Audit",
        "States": {
            "Audit": {
                "Type": "Parallel",
                "Branches": [inventory],
                "Catch": [
                    {"ErrorEquals": [_THRESHOLD], "ResultPath": "$.fault", "Next": "OverLimit"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "Elsewhere"},
                ],
                "End": True,
            },
            "OverLimit": {"Type": "Pass", "Result": "threshold", "ResultPath": "$.via",
                          "End": True},
            "Elsewhere": {"Type": "Pass", "Result": "other", "ResultPath": "$.via", "End": True},
        },
    }


def _missing(call, code: str) -> bool:
    """True when ``call`` raises ``code``; any other error propagates."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _build(ctx, sfn) -> str:
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name("sim2real-sfn-tol-")
    machine_arn = f"arn:aws:states:{ctx.region}:{account}:stateMachine:{name}"

    role = ctx.unique_name("sim2real-sfn-tol-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # A Distributed Map starts its child executions on the machine itself.
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"arn:aws:states:{ctx.region}:{account}:execution:{name}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="child-runs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="child-runs"), "NoSuchEntity"))

    for attempt in range(8):
        try:
            sfn.create_state_machine(name=name, roleArn=role_arn,
                                     definition=json.dumps(_definition()),
                                     tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            # The role created above is assumable only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 8))

    def _drop():
        if _missing(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                    "StateMachineDoesNotExist"):
            return
        # With no open execution, DELETING means the delete is final.
        for _ in range(15):
            try:
                if sfn.describe_state_machine(stateMachineArn=machine_arn)["status"] == "DELETING":
                    return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    return
                raise
            time.sleep(1)
        raise AssertionError("the state machine was not gone after its delete")

    ctx.on_cleanup(_drop)
    return machine_arn


def _run(ctx, sfn, machine_arn, allowed) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine_arn,
                              input=json.dumps({"rows": _ROWS, "allowed": allowed}))["executionArn"]
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution allowing {allowed!r} failures stayed RUNNING")
        time.sleep(2)


def _run_once_role_assumable(ctx, sfn, machine_arn, allowed) -> dict:
    """``_run``, repeated while Step Functions still cannot assume the just-created role."""
    for attempt in range(5):
        desc = _run(ctx, sfn, machine_arn, allowed)
        body = json.loads(desc.get("output") or "{}")
        fault = body.get("fault") if isinstance(body, dict) else None
        cause = f"{(fault or {}).get('Cause', '')} {desc.get('cause') or ''}"
        # IAM propagation of the new role; no other failure is retried.
        if "failed to assume the provided role" not in cause:
            return desc
        time.sleep(4 * (attempt + 1))
    raise AssertionError("Step Functions could not assume the new role after 5 executions")


def _map_run(sfn, execution_arn) -> dict:
    runs = []
    for page in sfn.get_paginator("list_map_runs").paginate(executionArn=execution_arn):
        runs.extend(page["mapRuns"])
    assert len(runs) == 1, f"the execution started {len(runs)!r} map runs, expected one"
    return sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Distributed Map in a Parallel branch that exceeds its tolerated failure count fails the
    branch with States.ExceedToleratedFailureThreshold, which the Parallel's catcher catches.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/maprun-fail-threshold.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _build(ctx, sfn)

    tolerated = _run_once_role_assumable(ctx, sfn, machine_arn, 1)
    assert tolerated["status"] == "SUCCEEDED", (
        f"allowing one failure the execution ended {tolerated['status']!r} "
        f"({tolerated.get('error')!r})"
    )
    out = json.loads(tolerated["output"])
    assert isinstance(out, list) and len(out) == 1 and len(out[0]) == len(_ROWS), (
        f"the Parallel output was {out!r}, expected one branch holding {len(_ROWS)!r} item results"
    )
    counted = sorted(r["counted"] for r in out[0] if "counted" in r)
    assert counted == ["s-1", "s-3"], f"the tolerated run counted {counted!r}, expected s-1, s-3"
    failed = [r for r in out[0] if r.get("Status") == "FAILED"]
    assert [r.get("Error") for r in failed] == ["Stock.Mismatch"], (
        f"the tolerated run reported failed items {failed!r}, expected one Stock.Mismatch"
    )
    counts = _map_run(sfn, tolerated["executionArn"])
    assert (counts["status"], counts["itemCounts"]["succeeded"], counts["itemCounts"]["failed"]) \
        == ("SUCCEEDED", 2, 1), (
        f"the tolerated map run read {counts['status']!r} {counts['itemCounts']!r}, expected "
        f"SUCCEEDED with 2 succeeded and 1 failed"
    )

    strict = _run_once_role_assumable(ctx, sfn, machine_arn, 0)
    assert strict["status"] == "SUCCEEDED", (
        f"allowing no failure the execution ended {strict['status']!r} ({strict.get('error')!r}); "
        f"the Parallel's catcher should have handled the branch failure"
    )
    out = json.loads(strict["output"])
    assert out.get("via") == "threshold", (
        f"the over-threshold branch was routed to {out.get('via')!r} with {out.get('fault')!r}, "
        f"expected the {_THRESHOLD} catcher"
    )
    assert (out.get("fault") or {}).get("Error") == _THRESHOLD, (
        f"the caught fault reads {out.get('fault')!r}, expected Error {_THRESHOLD}"
    )
    counts = _map_run(sfn, strict["executionArn"])
    items = counts["itemCounts"]
    assert (counts["status"], items["failed"], items["timedOut"], items["total"]) \
        == ("FAILED", 1, 0, len(_ROWS)), (
        f"the strict map run read {counts['status']!r} {items!r}, expected FAILED with exactly "
        f"the one planted item failed, none timed out and {len(_ROWS)!r} items in total"
    )
    assert items["succeeded"] + items["aborted"] == len(_ROWS) - 1, (
        f"the strict map run read {items!r}, expected each item other than the planted failure "
        f"to have succeeded or been aborted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
