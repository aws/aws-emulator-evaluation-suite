"""express-sync-execution-returns-output-and-billing-inline."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "express-sync-execution-returns-output-and-billing-inline"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSyncExecution on an EXPRESS machine runs the workflow to completion inside the one call,
    returning the ResultPath-merged output, ordered timestamps and a non-zero billing record — the
    only report an EXPRESS run ever gets, since it keeps no execution record to describe.
    """
    role_arn = _sfn_role(ctx)
    express = _create(ctx, name=ctx.unique_name("sim2real-scn-sfnx-"), role_arn=role_arn,
                      definition=_ASL, sm_type="EXPRESS")["stateMachineArn"]

    sync = ctx.client("stepfunctions").start_sync_execution(
        stateMachineArn=express, name=ctx.unique_name("sync-"), input=json.dumps({"taskId": "ok"})
    )

    assert sync["status"] == "SUCCEEDED", (
        f"the sync execution returned status {sync['status']!r}; StartSyncExecution must return a "
        f"TERMINAL status, never RUNNING (error={sync.get('error')!r})"
    )
    assert sync["stateMachineArn"] == express, (
        f"the sync response names stateMachineArn {sync['stateMachineArn']!r}, expected {express!r}"
    )

    out = json.loads(sync["output"])
    assert out["detail"] == {"taskId": "ok", "status": "NORMALIZED"}, (
        f"the sync output's derived detail is {out.get('detail')!r}; the Pass state must copy taskId "
        f"from the input and add the literal status NORMALIZED"
    )
    assert out["taskId"] == "ok", (
        f"the sync output dropped the original input: {out!r} — ResultPath merges, it does not replace"
    )

    assert sync["stopDate"] >= sync["startDate"], (
        f"the sync execution reports stopDate {sync['stopDate']!r} before startDate "
        f"{sync['startDate']!r}"
    )
    billing = sync["billingDetails"]
    assert billing["billedMemoryUsedInMB"] > 0, (
        f"billingDetails reports billedMemoryUsedInMB {billing.get('billedMemoryUsedInMB')!r}; an "
        f"execution that ran was billed for some memory"
    )
    assert billing["billedDurationInMilliseconds"] > 0, (
        f"billingDetails reports billedDurationInMilliseconds "
        f"{billing.get('billedDurationInMilliseconds')!r}; an execution that ran took some time"
    )

    # EXPRESS keeps no execution record to describe, so the sync response is the ONLY report of the
    # run. Asserted as the reason the output above had to be complete, not as a second claim.
    assert "executionArn" in sync, (
        f"the sync response carries no executionArn: {sorted(sync)!r} — it is the only handle an "
        f"EXPRESS run ever gets"
    )


_ASL = json.dumps(
    {
        "Comment": "reconciliation task orchestration",
        "StartAt": "Normalize",
        "States": {
            "Normalize": {
                "Type": "Pass",
                "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
                "ResultPath": "$.detail",
                "Next": "TaskSucceeded",
            },
            "TaskSucceeded": {"Type": "Succeed"},
        },
    }
)

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_ROLE_PROPAGATION_WAIT_S = 90.0


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD") -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs (no pollable condition)."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    kwargs = {"name": name, "definition": definition, "roleArn": role_arn,
              "tags": [{"key": "sim2real:managed", "value": "true"}]}
    if sm_type != "STANDARD":
        kwargs["type"] = sm_type
    deadline = time.monotonic() + _ROLE_PROPAGATION_WAIT_S
    last = None
    while True:
        try:
            resp = sfn.create_state_machine(**kwargs)
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateStateMachine still AccessDenied after {_ROLE_PROPAGATION_WAIT_S}s of "
                    f"role propagation: {last}"
                ) from exc
            time.sleep(3)
    arn = resp["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
