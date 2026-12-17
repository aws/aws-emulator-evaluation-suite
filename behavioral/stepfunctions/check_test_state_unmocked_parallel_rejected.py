"""test-state-unmocked-parallel-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-unmocked-parallel-rejected"
GROUP = "test-state"
SERVICES = ["stepfunctions"]

_BRANCHES = ["left", "right"]


def _drop(undo, *not_found):
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _branch_role(ctx, arn_prefix: str) -> str:
    """An assumable role limited to creating activities whose ARN starts with ``arn_prefix``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-tspar-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _undo():
        _drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="branch-mark"), "NoSuchEntity")
        _drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")

    ctx.on_cleanup(_undo)
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:CreateActivity",
                       "Resource": f"{arn_prefix}*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="branch-mark", PolicyDocument=json.dumps(policy))
    return arn


def _present(sfn, arn: str) -> bool:
    try:
        sfn.describe_activity(activityArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ActivityDoesNotExist":
            return False
        raise
    return True


def _branch_task(name: str) -> dict:
    """A task that creates the activity ``name``: it exists only if this task ran."""
    return {
        "Type": "Task",
        "Resource": "arn:aws:states:::aws-sdk:sfn:createActivity",
        "Parameters": {"Name": name},
        "End": True,
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """TestState refuses a Parallel state sent without a mock, and runs none of its branches; the
    identical Parallel state with a mock holding one result per branch succeeds from the mock and
    runs none either, though a lone task of the same shape as a branch task does run.
    """
    sfn = ctx.client("stepfunctions")
    stem = ctx.unique_name("sim2real-tspar-")
    base = f"arn:aws:states:{ctx.region}:{ctx.account}:activity:"
    names = {b: f"{stem}-{b}" for b in [*_BRANCHES, "solo"]}
    role_arn = _branch_role(ctx, base + stem + "-")
    for name in names.values():
        ctx.on_cleanup(lambda n=name: _drop(lambda: sfn.delete_activity(activityArn=base + n),
                                            "ActivityDoesNotExist"))

    # Positive control on the side channel: one branch task alone runs and creates its activity.
    # A fresh role's grant shows up as a failed task until it propagates.
    started = time.monotonic()
    for attempt in range(10):
        solo = sfn.test_state(definition=json.dumps(_branch_task(names["solo"])), roleArn=role_arn,
                              input="{}")
        if solo["status"] == "SUCCEEDED" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 10))
    assert solo["status"] == "SUCCEEDED", (
        f"a lone branch task did not run: status={solo['status']!r}, error={solo.get('error')!r}"
    )
    deadline = time.monotonic() + 60
    while not _present(sfn, base + names["solo"]):
        if time.monotonic() > deadline:
            raise AssertionError("the lone branch task's activity never became describable")
        time.sleep(1)
    latency = time.monotonic() - started

    parallel = {
        "Type": "Parallel",
        "Branches": [
            {"StartAt": f"Mark-{b}", "States": {f"Mark-{b}": _branch_task(names[b])}}
            for b in _BRANCHES
        ],
        "ResultPath": "$.legs",
        "Next": "Settle",
    }
    request = {"definition": json.dumps(parallel), "roleArn": role_arn,
               "input": json.dumps({"ticket": "p-1"})}

    code, message = _refused(lambda: sfn.test_state(**request))
    assert (code, message) == (
        "InvalidDefinition",
        "TestState API does not support Map or Parallel states. Supported state types include: "
        "[Task, Wait, Pass, Succeed, Fail, Choice]",
    ), f"an unmocked Parallel state gave {code!r}: {message!r}"
    ran = [b for b in _BRANCHES if _present(sfn, base + names[b])]
    assert ran == [], f"the refused Parallel request ran its branch tasks for {ran!r}"

    legs = [{"leg": b} for b in _BRANCHES]
    mocked = sfn.test_state(**request, mock={"result": json.dumps(legs),
                                             "fieldValidationMode": "NONE"})
    assert mocked["status"] == "SUCCEEDED", (
        f"the mocked Parallel state gave status {mocked['status']!r}, error={mocked.get('error')!r}"
    )
    assert mocked.get("nextState") == "Settle", f"nextState was {mocked.get('nextState')!r}"
    assert json.loads(mocked["output"]) == {"ticket": "p-1", "legs": legs}, (
        f"mocked Parallel output {mocked['output']!r} is not the input with the mock at $.legs"
    )
    ran = [b for b in _BRANCHES if _present(sfn, base + names[b])]
    assert ran == [], f"the mocked Parallel request ran its branch tasks for {ran!r}"

    # Neither request ran a branch: held for three times the control's latency, at least 10 s.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while True:
        ran = [b for b in _BRANCHES if _present(sfn, base + names[b])]
        assert ran == [], f"testing the Parallel state ran its branch tasks for {ran!r}"
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
