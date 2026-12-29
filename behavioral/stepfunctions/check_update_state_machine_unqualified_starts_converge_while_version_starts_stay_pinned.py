"""update-state-machine-unqualified-starts-converge-while-version-starts-stay-pinned."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-state-machine-unqualified-starts-converge-while-version-starts-stay-pinned"
GROUP = "update-propagation"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_IDENTITY_READ = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}],
}
_SETTLED_RUNS = 3


def _teardown(undo, *not_found: str):
    """Run ``undo()``; a failure other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _workflow(partition: str, label: str) -> str:
    """One SDK task reports the identity the run holds; a Pass state adds the label."""
    return json.dumps({
        "Comment": f"labelled {label}",
        "StartAt": "Identity",
        "States": {
            "Identity": {
                "Type": "Task",
                "Resource": f"arn:{partition}:states:::aws-sdk:sts:getCallerIdentity",
                "Parameters": {},
                "ResultSelector": {"principal.$": "$.Arn"},
                "Next": "Label",
            },
            "Label": {"Type": "Pass", "Parameters": {"principal.$": "$.principal", "label": label}, "End": True},
        },
    })


def _service_role(ctx, iam, name: str) -> str:
    """A tagged role Step Functions may assume, allowed only to read its own identity."""
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="identity", PolicyDocument=json.dumps(_IDENTITY_READ))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="identity"), "NoSuchEntity"))
    return arn


def _new_machine(sfn, name: str, definition: str, role_arn: str, publish: bool) -> dict:
    """CreateStateMachine, retried with backoff while the new role is refused as not assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD", publish=publish,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _remove_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, then wait for not-found so the roles outlive the machine."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 300
    pause = 1.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("DescribeStateMachine still answered 300 s after the delete")


def _finish(sfn, exec_arn: str) -> dict:
    """DescribeExecution polled until the run leaves RUNNING."""
    deadline = time.monotonic() + 90
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, "an execution stayed RUNNING for 90 s"
        time.sleep(1)


def _start(sfn, target_arn: str, *, warmup: bool = False) -> tuple[str, dict, dict]:
    """Start and finish one run; with ``warmup``, retry while the role is not yet assumable."""
    for attempt in range(8 if warmup else 1):
        exec_arn = sfn.start_execution(stateMachineArn=target_arn, input="{}")["executionArn"]
        desc = _finish(sfn, exec_arn)
        if desc["status"] == "SUCCEEDED":
            return exec_arn, desc, json.loads(desc["output"])
        pending_role = warmup and desc.get("error") == "States.TaskFailed" and (
            "is not authorized to assume" in (desc.get("cause") or ""))
        assert pending_role and attempt < 7, (
            f"a run ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
        )
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _role_of(principal: str, account: str) -> str:
    m = re.fullmatch(rf"arn:[^:]+:sts::{account}:assumed-role/([^/]+)/[^/]+", principal)
    assert m, f"the run's principal {principal!r} is not an assumed role of this account"
    return m.group(1)


def _ran(sfn, exec_arn: str, output: dict, account: str) -> tuple:
    """(label, role held, recorded definition, recorded role) for one finished run."""
    rec = sfn.describe_state_machine_for_execution(executionArn=exec_arn)
    return (output.get("label"), _role_of(output.get("principal", ""), account),
            rec["definition"], rec["roleArn"].rsplit("/", 1)[-1])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """After UpdateStateMachine swaps definition and role, starts on the unqualified ARN settle on
    the new pair, while starts on the version published before the update keep the old pair.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_UpdateStateMachine.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-state-machine-version.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    old_role = ctx.unique_name("sim2real-sfn-pin-a-")
    new_role = ctx.unique_name("sim2real-sfn-pin-b-")
    old_role_arn = _service_role(ctx, iam, old_role)
    new_role_arn = _service_role(ctx, iam, new_role)
    partition = old_role_arn.split(":")[1]
    old_def = _workflow(partition, "before")
    new_def = _workflow(partition, "after")

    # A throwaway machine under the new role shows the service can assume it before the update.
    probe = _new_machine(sfn, ctx.unique_name("sim2real-sfn-pin-probe-"), new_def, new_role_arn, False)
    probe_arn = probe["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=probe_arn: _remove_machine(sfn, a), "StateMachineDoesNotExist"))
    _, _, probe_out = _start(sfn, probe_arn, warmup=True)
    assert _role_of(probe_out["principal"], ctx.account) == new_role, (
        f"the probe machine ran as {probe_out['principal']!r}, not under its own role"
    )
    sfn.delete_state_machine(stateMachineArn=probe_arn)

    created = _new_machine(sfn, ctx.unique_name("sim2real-sfn-pin-"), old_def, old_role_arn, True)
    machine = created["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=machine: _remove_machine(sfn, a), "StateMachineDoesNotExist"))
    version = created.get("stateMachineVersionArn")
    assert version == f"{machine}:1", f"publishing at create returned version ARN {version!r}"

    old_pair = ("before", old_role, old_def, old_role)
    new_pair = ("after", new_role, new_def, new_role)
    first_arn, _, first_out = _start(sfn, machine, warmup=True)
    first = _ran(sfn, first_arn, first_out, ctx.account)
    assert first == old_pair, f"the run before the update was {first!r}, expected {old_pair!r}"

    sfn.update_state_machine(stateMachineArn=machine, definition=new_def, roleArn=new_role_arn)

    # Starts right after the update may still get the earlier pair; they settle once
    # several runs in a row hold the new one.
    labels, streak = [], 0
    deadline = time.monotonic() + max(30.0, min(150.0, (ctx.time_left() or 300.0) - 120.0))
    for _ in range(15):
        exec_arn, _, out = _start(sfn, machine)
        got = _ran(sfn, exec_arn, out, ctx.account)
        labels.append(got[0])
        assert got in (old_pair, new_pair), (
            f"a run after the update held {got!r}; expected all of {old_pair!r} or all of {new_pair!r}"
        )
        streak = streak + 1 if got == new_pair else 0
        if streak >= _SETTLED_RUNS or time.monotonic() > deadline:
            break
    assert streak >= _SETTLED_RUNS, (
        f"unqualified starts did not settle on the updated pair; labels in order {labels!r}"
    )

    pinned_arn, pinned_desc, pinned_out = _start(sfn, version)
    pinned = _ran(sfn, pinned_arn, pinned_out, ctx.account)
    assert pinned == old_pair, (
        f"a start on version 1 after the update ran {pinned!r}, expected the published {old_pair!r}"
    )
    assert pinned_desc.get("stateMachineVersionArn") == version, (
        f"the version run records stateMachineVersionArn {pinned_desc.get('stateMachineVersionArn')!r}"
    )

    as_published = sfn.describe_state_machine(stateMachineArn=version)
    current = sfn.describe_state_machine(stateMachineArn=machine)
    assert (as_published["definition"], as_published["roleArn"]) == (old_def, old_role_arn), (
        f"version 1 now describes role {as_published['roleArn'].rsplit('/', 1)[-1]!r} and a "
        f"definition equal to the original: {as_published['definition'] == old_def!r}"
    )
    assert (current["definition"], current["roleArn"]) == (new_def, new_role_arn), (
        f"the machine describes role {current['roleArn'].rsplit('/', 1)[-1]!r} and a definition "
        f"equal to the update: {current['definition'] == new_def!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
