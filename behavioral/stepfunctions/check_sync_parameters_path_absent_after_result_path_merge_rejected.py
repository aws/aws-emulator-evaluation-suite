"""sync-parameters-path-absent-after-result-path-merge-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-parameters-path-absent-after-result-path-merge-rejected"
GROUP = "express_workflows"
SERVICES = ["stepfunctions"]

_WANTED_PATH = "$.order.id"
_WANTED_FIELD = "orderId.$"


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _definition() -> str:
    """Stamp merges a fixed tier into the input; Shape then builds a payload from two paths."""
    return json.dumps(
        {
            "StartAt": "Stamp",
            "States": {
                "Stamp": {
                    "Type": "Pass",
                    "Result": {"tier": "gold"},
                    "ResultPath": "$.stamp",
                    "Next": "Shape",
                },
                "Shape": {
                    "Type": "Pass",
                    "Parameters": {
                        _WANTED_FIELD: _WANTED_PATH,
                        "tier.$": "$.stamp.tier",
                        "source": "static",
                    },
                    "End": True,
                },
            },
        }
    )


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfnparam-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine, then poll until it is gone so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine still describes as {status!r} after its delete")
        time.sleep(2.0)


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the EXPRESS machine, retrying while the new role's trust is not yet usable."""
    name = ctx.unique_name("sim2real-sfnparam-")
    deadline = time.monotonic() + max(30.0, min(150.0, _time_left(ctx) - 60.0))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=_definition(),
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise AssertionError(
                    f"CreateStateMachine stayed AccessDenied while the new role propagated: {exc}"
                ) from exc
            time.sleep(min(2.0 * (attempt + 1), 15.0))
            continue
        ctx.on_cleanup(
            _teardown(lambda a=arn: _delete_machine_and_wait(sfn, a, 40.0), "StateMachineDoesNotExist")
        )
        return arn
    raise AssertionError("CreateStateMachine never returned a state machine ARN")


def _run_sync(sfn, arn: str, payload: dict) -> dict:
    try:
        return sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(payload))
    except ClientError as exc:
        err = exc.response.get("Error", {})
        raise AssertionError(
            "StartSyncExecution must answer an execution's own runtime failure inside a "
            f"success response; it raised {err.get('Code')!r} ({err.get('Message')!r})"
        ) from exc


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Pass state's Parameters path that the merged input lacks fails a sync Express run with
    States.Runtime naming the path, the field and the merged input; with the field it succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-inputpath-params.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartSyncExecution.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)
    sm_arn = _make_machine(ctx, sfn, role_arn)

    order_id = ctx.unique_name("ord-")
    sku = ctx.unique_name("sku-")

    # Positive control: the referenced field exists, so Shape builds its payload.
    ok = _run_sync(sfn, sm_arn, {"order": {"id": order_id}})
    assert ok["status"] == "SUCCEEDED", (
        f"with order.id present the run must SUCCEED; got {ok['status']!r} "
        f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    want = {"orderId": order_id, "tier": "gold", "source": "static"}
    got = json.loads(ok["output"])
    assert got == want, f"Shape must build {want!r} from the merged input, got {got!r}"

    # Subject: the same machine, order holds a sku but no id.
    bad = _run_sync(sfn, sm_arn, {"order": {"sku": sku}})
    assert bad["status"] == "FAILED", (
        f"a Parameters path absent from the input must FAIL the run; got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {bad.get('error')!r}"
    )
    cause = bad.get("cause") or ""
    stamp = json.dumps({"tier": "gold"}, separators=(",", ":"))
    for part in ("'Shape'", f"'{_WANTED_PATH}'", f"'{_WANTED_FIELD}'", stamp, sku):
        assert part in cause, f"the cause must carry {part!r}; got {cause!r}"
    assert "output" not in bad, (
        f"a FAILED sync run carries no output; it carried {bad.get('output')!r}"
    )

    # The refusal is bound to the input alone: the identical machine still succeeds afterwards.
    again = _run_sync(sfn, sm_arn, {"order": {"id": order_id, "sku": sku}})
    assert again["status"] == "SUCCEEDED", (
        f"restoring order.id must SUCCEED again; got {again['status']!r} "
        f"cause={again.get('cause')!r}"
    )
    assert json.loads(again["output"]) == want, (
        f"the restored run must build {want!r}, got {again['output']!r}"
    )

    # Delete here, where the budget allows the wait, so the role is removed only once it is gone.
    _delete_machine_and_wait(sfn, sm_arn, max(30.0, _time_left(ctx) - 90.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
