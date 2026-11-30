"""absent-role-accepted-at-create-then-execution-fails."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "absent-role-accepted-at-create-then-execution-fails"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A roleArn naming a role that does not exist is accepted at create and only fails at
    execution, where the Task state reports States.TaskFailed and names the unassumable role.
    Create must not validate the role's existence; execution must.
    """
    sfn = ctx.client("stepfunctions")
    real_role = _sfn_role(ctx, allow_sts=True)
    account = ctx.client("sts").get_caller_identity()["Account"]
    absent_role = f"arn:aws:iam::{account}:role/{ctx.unique_name('sim2real-scn-absent-')}"

    broken = _create(ctx, name=ctx.unique_name("sim2real-scn-sfnb-"), role_arn=absent_role,
                     definition=_TASK_ASL)
    desc = sfn.describe_state_machine(stateMachineArn=broken["stateMachineArn"])
    assert desc["roleArn"] == absent_role, (
        f"the create stored roleArn {desc['roleArn']!r} instead of the absent role {absent_role!r} — "
        f"it must be recorded verbatim, unresolved"
    )
    assert desc["status"] == "ACTIVE", (
        f"a machine with an unassumable role reports status {desc['status']!r}; real AWS marks it "
        f"ACTIVE because the role is not checked until execution"
    )

    broken_exec = sfn.start_execution(
        stateMachineArn=broken["stateMachineArn"], name=ctx.unique_name("broken-"), input="{}"
    )["executionArn"]
    failed = _terminal(ctx, broken_exec)
    assert failed["status"] == "FAILED", (
        f"the execution under the absent role reached {failed['status']!r}, expected FAILED"
    )
    assert failed["error"] == "States.TaskFailed", (
        f"the failure is reported as {failed.get('error')!r}, expected States.TaskFailed — the Task "
        f"state is where the role is first needed"
    )
    assert absent_role in str(failed.get("cause")), (
        f"the failure cause {failed.get('cause')!r} does not name the unassumable role "
        f"{absent_role!r}, so the diagnosis is not attributable"
    )
    assert "output" not in failed, (
        f"the failed execution carries output {failed.get('output')!r}; the Task never ran"
    )

    # positive control: the identical definition under a REAL role reaches SUCCEEDED
    good = _create(ctx, name=ctx.unique_name("sim2real-scn-sfng-"), role_arn=real_role,
                   definition=_TASK_ASL)
    good_exec = _start_when_assumable(ctx, good["stateMachineArn"], ctx.unique_name("good-"))
    ok = _terminal(ctx, good_exec)
    assert ok["status"] == "SUCCEEDED", (
        f"the control execution reached {ok['status']!r} (error={ok.get('error')!r}, "
        f"cause={ok.get('cause')!r}); without it the failure above could be the definition's fault"
    )
    assert json.loads(ok["output"])["Account"] == account, (
        f"the control's Task produced {ok['output']!r}, which does not report account {account!r} — "
        f"the role was assumed but the call did not run"
    )


#: A Task state, because a Pass state needs no role at all: the role is only reached when the
#: interpreter has to call another service on the caller's behalf.
_TASK_ASL = json.dumps(
    {
        "Comment": "identity probe",
        "StartAt": "WhoAmI",
        "States": {
            "WhoAmI": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:sts:getCallerIdentity",
                "Parameters": {},
                "End": True,
            }
        },
    }
)

_STS_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}],
    }
)


def _start_when_assumable(ctx, state_machine_arn: str, name: str) -> str:
    """Start the control execution, retrying while the fresh role is still not assumable.

    IAM exposes no condition that reports a role has become effective, so the bounded retry at first
    USE of the permission is what makes the control correct. Here the first use is inside the
    execution, so the retry is on the execution's own outcome rather than on the API call.
    """
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + 120.0
    attempt = 0
    last = None
    while time.monotonic() < deadline:
        attempt += 1
        arn = sfn.start_execution(
            stateMachineArn=state_machine_arn, name=f"{name}-{attempt}", input="{}"
        )["executionArn"]
        last = _terminal(ctx, arn)
        if last["status"] == "SUCCEEDED":
            return arn
        time.sleep(5)
    raise AssertionError(
        f"the control execution never succeeded within 120s of role propagation. Last: {last!r}"
    )

def _terminal(ctx, execution_arn: str, *, timeout_s: float = 120.0) -> dict:
    """Poll DescribeExecution to any terminal status. Never asserts how long it took."""
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = sfn.describe_execution(executionArn=execution_arn)
        if last["status"] != "RUNNING":
            return last
        time.sleep(2)
    raise AssertionError(
        f"{execution_arn} was still RUNNING after {timeout_s}s. Last describe: {last!r}"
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
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own not-found codes mean it is already gone.
    """
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sfn_role(ctx, *, allow_sts: bool = False) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]

    def _cleanup() -> None:
        if allow_sts:
            _teardown(
                lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="sts"),
                "NoSuchEntity",
            )()
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")()

    ctx.on_cleanup(_cleanup)
    if allow_sts:
        iam.put_role_policy(RoleName=role_name, PolicyName="sts", PolicyDocument=_STS_POLICY)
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
    # DeleteStateMachine is itself idempotent (no not-found error on a missing ARN), so any
    # ClientError here is a real failure, never a sign the resource was already gone.
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
