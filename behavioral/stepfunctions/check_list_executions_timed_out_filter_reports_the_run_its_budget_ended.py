"""list-executions-timed-out-filter-reports-the-run-its-budget-ended."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-timed-out-filter-reports-the-run-its-budget-ended"
GROUP = "execution-listing"
SERVICES = ["stepfunctions"]

_BUDGET_S = 3

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

# The run told to hold sits in a Wait far past the machine's TimeoutSeconds; the other skips it.
_MACHINE = {
    "StartAt": "Route",
    "TimeoutSeconds": _BUDGET_S,
    "States": {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.hold", "BooleanEquals": True, "Next": "Linger"}],
            "Default": "Quick",
        },
        "Linger": {"Type": "Wait", "Seconds": 90, "Next": "Quick"},
        "Quick": {"Type": "Pass", "End": True},
    },
}


def _ignore_missing(undo, *codes):
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_machine(sfn, arn):
    """Delete, then read until the machine is gone or marked DELETING, which starts no new run."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(1.5)
    raise AssertionError(f"the state machine still reads {status!r} 30 s after its delete")


def _make_machine(ctx, sfn, role_arn):
    name = ctx.unique_name("sim2real-lxto-sm-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_MACHINE),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A just-created role is not assumable by the service for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
            continue
        ctx.on_cleanup(_ignore_missing(lambda a=arn: _drop_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _finish(sfn, arn, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s} s: {desc['status']!r}")
        time.sleep(1.0)


def _listed(sfn, machine, status=None):
    kwargs = {"stateMachineArn": machine}
    if status:
        kwargs["statusFilter"] = status
    rows = []
    for page in sfn.get_paginator("list_executions").paginate(**kwargs):
        rows.extend(page["executions"])
    return {row["executionArn"]: row for row in rows}


def _until_listed(sfn, machine, wanted, status=None, budget_s=60.0):
    """ListExecutions is eventually consistent: read until every wanted run appears."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _listed(sfn, machine, status)
        if all(arn in rows for arn in wanted):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListExecutions(statusFilter={status!r}) never listed all of {len(wanted)} run(s); "
                f"it listed {sorted((r['name'], r['status']) for r in rows.values())!r}"
            )
        time.sleep(1.5)


# timing:real-time — workflow: 3 s https://docs.aws.amazon.com/step-functions/latest/dg/statemachine-structure.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A run stopped by its state machine's TimeoutSeconds is listed with status TIMED_OUT and is
    the only run the TIMED_OUT filter returns, while its finished sibling is listed as SUCCEEDED.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListExecutions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-lxto-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _make_machine(ctx, sfn, role_arn)

    runs = {}
    for label, hold in (("held", True), ("brief", False)):
        arn = sfn.start_execution(
            stateMachineArn=machine,
            name=ctx.unique_name(f"sim2real-lxto-{label}-"),
            input=json.dumps({"hold": hold}),
        )["executionArn"]
        ctx.on_cleanup(
            _ignore_missing(lambda a=arn: sfn.stop_execution(executionArn=a), "ExecutionDoesNotExist")
        )
        runs[label] = arn

    held = _finish(sfn, runs["held"], 120.0)
    brief = _finish(sfn, runs["brief"], 60.0)
    assert held["status"] == "TIMED_OUT", (
        f"the run left in a 90 s Wait under TimeoutSeconds={_BUDGET_S} ended {held['status']!r}"
    )
    assert brief["status"] == "SUCCEEDED", f"the run that skipped the Wait ended {brief['status']!r}"

    timed_out = _until_listed(sfn, machine, [runs["held"]], "TIMED_OUT")
    assert runs["brief"] not in timed_out, (
        "the TIMED_OUT filter also returned the run that SUCCEEDED: "
        f"{sorted((r['name'], r['status']) for r in timed_out.values())!r}"
    )
    assert {r["status"] for r in timed_out.values()} == {"TIMED_OUT"}, (
        f"the TIMED_OUT filter returned rows of status {sorted({r['status'] for r in timed_out.values()})!r}"
    )
    row = timed_out[runs["held"]]
    assert row["stateMachineArn"] == machine, (
        f"the timed-out row names state machine {row['stateMachineArn']!r}, expected the one started"
    )
    assert "stopDate" in row and row["stopDate"] >= row["startDate"], (
        f"the timed-out row must carry a stopDate not before its startDate: {row!r}"
    )

    succeeded = _until_listed(sfn, machine, [runs["brief"]], "SUCCEEDED")
    assert runs["held"] not in succeeded, (
        f"the SUCCEEDED filter returned the timed-out run as {succeeded[runs['held']]['status']!r}"
    )

    everything = _until_listed(sfn, machine, list(runs.values()))
    statuses = {label: everything[arn]["status"] for label, arn in runs.items()}
    assert statuses == {"held": "TIMED_OUT", "brief": "SUCCEEDED"}, (
        f"the unfiltered listing reports {statuses!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
