"""start-execution-grant-on-one-state-machine-covers-its-version-and-sibling-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-grant-on-one-state-machine-covers-its-version-and-sibling-denied"
GROUP = "authorization"
SERVICES = ["stepfunctions"]

_PASS_ONLY = json.dumps({"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 30.0))
    return time.monotonic() + cap


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _new_role(ctx, iam, prefix: str, principal: dict) -> tuple[str, str]:
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    return role, arn


def _with_backoff(call, code: str):
    """``call()``, retried while it raises ``code``: a new role or policy is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _denial_parts(message: str) -> tuple[str, str]:
    """The denial sentence and the per-request authorization-details pointer AWS appends to it."""
    head, sep, pointer = message.partition(". Go to ")
    return head, pointer if sep else ""


def _as_session(ctx, session: dict):
    creds = session["Credentials"]
    return ctx.client("stepfunctions", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _grant(iam, role: str, machines: list[str]) -> None:
    iam.put_role_policy(RoleName=role, PolicyName="start", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartExecution",
                       "Resource": machines}],
    }))


def _settled(ctx, sfn, execution_arn: str) -> dict:
    until = _deadline(ctx, 60.0)
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > until:
            raise AssertionError("a Pass-only execution was still RUNNING at its deadline")
        time.sleep(1)


def _listed(sfn, machine_arn: str) -> list[str]:
    return [
        e["executionArn"]
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
        for e in page["executions"]
    ]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartExecution is authorized on the state machine ARN: a grant on one machine admits its
    version ARN too but not a sibling machine, which is AccessDeniedException until granted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/auth-version-alias.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    _, exec_role_arn = _new_role(ctx, iam, "sim2real-sfnauth-exec-",
                                 {"Service": "states.amazonaws.com"})

    granted_name = ctx.unique_name("sim2real-sfnauth-a-")
    sibling_name = ctx.unique_name("sim2real-sfnauth-b-")
    granted = _with_backoff(lambda: sfn.create_state_machine(
        name=granted_name, definition=_PASS_ONLY, roleArn=exec_role_arn, publish=True,
        tags=[{"key": "sim2real", "value": CHECK}]), "AccessDeniedException")
    granted_arn = granted["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=granted_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    version_arn = granted["stateMachineVersionArn"]
    assert version_arn == f"{granted_arn}:1", (
        f"publish=True returned version ARN {version_arn!r}, expected {granted_arn + ':1'!r}"
    )
    sibling_arn = _with_backoff(lambda: sfn.create_state_machine(
        name=sibling_name, definition=_PASS_ONLY, roleArn=exec_role_arn,
        tags=[{"key": "sim2real", "value": CHECK}]), "AccessDeniedException")["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=sibling_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    machine_form = rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
    assert re.fullmatch(machine_form + re.escape(sibling_name), sibling_arn), (
        f"sibling stateMachineArn has an unexpected form: {sibling_arn!r}"
    )

    caller_role, caller_role_arn = _new_role(
        ctx, iam, "sim2real-sfnauth-caller-", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"})
    _grant(iam, caller_role, [granted_arn])
    session = _with_backoff(lambda: sts.assume_role(
        RoleArn=caller_role_arn, RoleSessionName="start-scope"), "AccessDenied")
    caller_arn = session["AssumedRoleUser"]["Arn"]
    assert caller_arn == (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_role}/start-scope"
    ), f"assumed-role ARN has an unexpected form: {caller_arn!r}"
    caller = _as_session(ctx, session)

    plain = _with_backoff(lambda: caller.start_execution(stateMachineArn=granted_arn),
                          "AccessDeniedException")["executionArn"]
    pinned = caller.start_execution(stateMachineArn=version_arn)["executionArn"]
    execution_form = (rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
                      rf"{re.escape(granted_name)}:[0-9a-f-]{{36}}")
    for arn in (plain, pinned):
        assert re.fullmatch(execution_form, arn), f"executionArn has an unexpected form: {arn!r}"
    pinned_run = _settled(ctx, sfn, pinned)
    assert pinned_run["status"] == "SUCCEEDED", f"version run ended {pinned_run['status']!r}"
    assert pinned_run.get("stateMachineVersionArn") == version_arn, (
        f"version run names version {pinned_run.get('stateMachineVersionArn')!r}, "
        f"expected {version_arn!r}"
    )

    denial = (
        f"User: {caller_arn} is not authorized to perform: states:StartExecution on resource: "
        f"{sibling_arn} because no identity-based policy allows the states:StartExecution action"
    )
    code, message = _refusal(lambda: caller.start_execution(stateMachineArn=sibling_arn))
    head, pointer = _denial_parts(message)
    assert (code, head) == ("AccessDeniedException", denial), (
        f"StartExecution on an ungranted state machine gave {code!r}: {head!r}, "
        f"expected AccessDeniedException: {denial!r}"
    )
    # The pointer carries an authorization id minted per request; only its form is stable.
    assert re.fullmatch(
        r"\S+ for complete details, or call the GetRequestAuthorizationDetails API with the "
        r"following authorization id: [a-z0-9]+", pointer,
    ), f"the denial's authorization-details pointer has an unexpected form: {pointer!r}"
    assert _listed(sfn, sibling_arn) == [], "the refused StartExecution left an execution behind"

    _grant(iam, caller_role, [granted_arn, sibling_arn])
    delay = 2.0
    for attempt in range(10):
        renewed = _as_session(ctx, sts.assume_role(RoleArn=caller_role_arn,
                                                   RoleSessionName="start-scope"))
        try:
            admitted = renewed.start_execution(stateMachineArn=sibling_arn)["executionArn"]
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], _denial_parts(exc.response["Error"]["Message"])[0])
            if seen != ("AccessDeniedException", denial) or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    assert re.fullmatch(
        rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(sibling_name)}:[0-9a-f-]{{36}}", admitted,
    ), f"executionArn has an unexpected form: {admitted!r}"
    assert _settled(ctx, sfn, admitted)["status"] == "SUCCEEDED", "the admitted run did not succeed"

    until = _deadline(ctx, 60.0)
    while True:
        on_sibling = _listed(sfn, sibling_arn)
        if on_sibling or time.monotonic() > until:
            break
        time.sleep(1)
    assert on_sibling == [admitted], (
        f"the sibling lists {len(on_sibling)} execution(s), expected only the admitted one"
    )
    plain_run = _settled(ctx, sfn, plain)
    assert plain_run["status"] == "SUCCEEDED", f"unqualified run ended {plain_run['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
