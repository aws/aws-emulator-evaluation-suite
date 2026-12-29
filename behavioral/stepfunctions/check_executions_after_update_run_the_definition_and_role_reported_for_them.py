"""executions-after-update-run-the-definition-and-role-reported-for-them."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "executions-after-update-run-the-definition-and-role-reported-for-them"
GROUP = "versioning"
SERVICES = ["stepfunctions"]


def _flow(word: str) -> str:
    return json.dumps({"StartAt": "Emit", "States": {
        "Emit": {"Type": "Pass", "Result": {"word": word}, "End": True}}})


def _gone_ok(undo, *codes):
    """Teardown that treats only the given not-found codes as already deleted."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _stop_unless_done(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-sfnupd-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _new_role_retry(fn):
    """Retry a call naming a role Step Functions cannot assume yet."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 12))
    raise AssertionError("the new role never became usable")


def _run_once(ctx, sfn, target: str) -> dict:
    """Start one execution of ``target``, wait for it to end, and pair its output with what
    DescribeStateMachineForExecution says it ran."""
    arn = sfn.start_execution(stateMachineArn=target, input="{}")["executionArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: _stop_unless_done(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + 60.0
    while True:
        done = sfn.describe_execution(executionArn=arn)
        if done["status"] != "RUNNING":
            break
        assert time.monotonic() < deadline, f"execution still RUNNING after 60 s: {done['status']!r}"
        time.sleep(1.0)
    assert done["status"] == "SUCCEEDED", f"a Pass-only execution ended {done['status']!r}"
    ran = sfn.describe_state_machine_for_execution(executionArn=arn)
    return {
        "output": json.loads(done["output"])["word"],
        "defined": json.loads(ran["definition"])["States"]["Emit"]["Result"]["word"],
        "role": ran["roleArn"],
        "revision": ran.get("revisionId"),
        "version": done.get("stateMachineVersionArn"),
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateStateMachine, every execution's output matches the definition and role that
    DescribeStateMachineForExecution reports for it, a version published by the update runs the
    new pair at once, and unqualified starts converge on it while the old version keeps the old pair.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-statemachines.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    first_role = _role(ctx, iam)
    second_role = _role(ctx, iam)
    pairs = {"before": first_role, "after": second_role}

    name = ctx.unique_name("sim2real-sfnupd-")[:80]
    created = _new_role_retry(lambda: sfn.create_state_machine(
        name=name, definition=_flow("before"), roleArn=first_role, type="STANDARD", publish=True,
        tags=[{"key": "sim2real", "value": CHECK}]))
    sm_arn = created["stateMachineArn"]
    ctx.on_cleanup(_gone_ok(lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        sm_arn), f"state machine ARN has an unexpected form: {sm_arn!r}"
    old_version = created["stateMachineVersionArn"]
    assert old_version == f"{sm_arn}:1", f"CreateStateMachine published {old_version!r}"

    updated = _new_role_retry(lambda: sfn.update_state_machine(
        stateMachineArn=sm_arn, definition=_flow("after"), roleArn=second_role, publish=True))
    new_version = updated["stateMachineVersionArn"]
    assert new_version == f"{sm_arn}:2", f"UpdateStateMachine published {new_version!r}"
    assert isinstance(updated.get("revisionId"), str) and updated["revisionId"], (
        f"UpdateStateMachine returned no revisionId: {updated!r}")

    pinned_new = _run_once(ctx, sfn, new_version)
    assert pinned_new == {"output": "after", "defined": "after", "role": second_role,
                          "revision": updated["revisionId"], "version": new_version}, (
        f"an execution of the version the update published ran {pinned_new!r}")
    pinned_old = _run_once(ctx, sfn, old_version)
    assert (pinned_old["output"], pinned_old["defined"], pinned_old["role"], pinned_old["version"]) == (
        "before", "before", first_role, old_version), f"an execution of version 1 ran {pinned_old!r}"

    # Unqualified starts may briefly run the previous pair; each must still be self-consistent,
    # and the update must take over: two consecutive executions on the new pair.
    seen, streak = [], 0
    while streak < 2:
        assert len(seen) < 10, f"unqualified executions never settled on the update: {seen!r}"
        got = _run_once(ctx, sfn, sm_arn)
        seen.append((got["output"], got["defined"]))
        assert got["output"] == got["defined"], f"an execution's output disagrees with its definition: {got!r}"
        assert pairs.get(got["defined"]) == got["role"], (
            f"an execution ran definition {got['defined']!r} under the other revision's role")
        assert got["version"] is None, f"an unqualified execution reported a version: {got['version']!r}"
        streak = streak + 1 if got["output"] == "after" else 0

    current = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert (json.loads(current["definition"])["States"]["Emit"]["Result"]["word"], current["roleArn"]) == (
        "after", second_role), "DescribeStateMachine does not report the updated definition and role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
