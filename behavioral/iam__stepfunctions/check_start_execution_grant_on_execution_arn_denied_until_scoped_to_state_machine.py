"""start-execution-grant-on-execution-arn-denied-until-scoped-to-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-grant-on-execution-arn-denied-until-scoped-to-state-machine"
GROUP = "resource-scoped-authorization"
SERVICES = ["iam", "stepfunctions"]

_TAG = {"Key": "sim2real", "Value": CHECK}

# An AccessDenied ends with a pointer to a server-minted, per-request authorization id, given
# twice (in a console URL and on its own); every other character is pinned.
_AUTHZ_TAIL = (
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(\w+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: \1"
)


def _expected_denial(message, head):
    """``head`` followed by the authorization-details pointer that ends ``message``: the pointer's
    region and per-request authorization id are the only parts read back from it."""
    found = re.search(_AUTHZ_TAIL + r"\Z", message or "")
    return head + (found.group(0) if found else ". Go to <authorization-details pointer>")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of a refused call; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, principal: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-sescope-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    return name


def _grant(iam, role: str, resource: str) -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": resource}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="start", PolicyDocument=json.dumps(doc))


def _assume(ctx, sts, role: str):
    """Credentials of ``role``, retried while IAM propagates the new trust; returns (ARN, sfn client)."""
    for attempt in range(10):
        try:
            got = sts.assume_role(
                RoleArn=f"arn:aws:iam::{ctx.account}:role/{role}", RoleSessionName="starter"
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    keys = got["Credentials"]
    client = ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return got["AssumedRoleUser"]["Arn"], client


def _start_when_permitted(client, machine: str) -> str:
    """StartExecution, retried while a just-written grant propagates; returns the execution ARN."""
    for attempt in range(10):
        try:
            return client.start_execution(stateMachineArn=machine, input="{}")["executionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable: the retry loop either returns or raises")


def _executions(sfn, machine: str) -> set:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
    return {e["executionArn"] for page in pages for e in page["executions"]}


def _listed(ctx, sfn, machine: str, execution: str) -> set:
    """ListExecutions of ``machine`` polled until it shows ``execution``; raises at its deadline."""
    left = ctx.time_left()
    budget_s = 90 if left is None else min(90, left - 30)
    deadline = time.monotonic() + budget_s
    while True:
        seen = _executions(sfn, machine)
        if execution in seen:
            return seen
        assert time.monotonic() < deadline, (
            f"ListExecutions did not show a started execution within {budget_s:.0f}s: {len(seen)} listed"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """states:StartExecution is authorized against the state machine ARN: a grant naming the machine's
    execution ARNs refuses the start that a twin grant on the machine ARN admits, for that machine only.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concept-create-iam-advanced.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sfn = ctx.client("stepfunctions")

    exec_role = _role(ctx, iam, {"Service": "states.amazonaws.com"})
    exec_role_arn = f"arn:aws:iam::{ctx.account}:role/{exec_role}"
    definition = json.dumps({"StartAt": "Done", "States": {"Done": {"Type": "Pass", "End": True}}})

    machines = []
    for _ in range(2):
        name = ctx.unique_name("sim2real-xsvc-sescope-sm-")
        for attempt in range(10):
            try:
                arn = sfn.create_state_machine(
                    name=name, definition=definition, roleArn=exec_role_arn,
                    tags=[{"key": "sim2real", "value": CHECK}],
                )["stateMachineArn"]
                break
            except ClientError as exc:
                # A just-created role reads as not assumable by Step Functions until it propagates.
                if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 20))
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        machines.append(arn)
    granted, other = machines
    granted_execs = granted.replace(":stateMachine:", ":execution:", 1) + ":*"

    account_root = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    scoped = _role(ctx, iam, account_root)
    _grant(iam, scoped, granted)
    misscoped = _role(ctx, iam, account_root)
    _grant(iam, misscoped, granted_execs)
    scoped_arn, scoped_sfn = _assume(ctx, sts, scoped)
    misscoped_arn, misscoped_sfn = _assume(ctx, sts, misscoped)

    # Positive control: a grant on the state machine ARN starts that machine and no other.
    first = _start_when_permitted(scoped_sfn, granted)

    def denial(caller: str, machine: str, message: str):
        return (
            "AccessDeniedException",
            _expected_denial(message, (
                f"User: {caller} is not authorized to perform: states:StartExecution on resource: "
                f"{machine} because no identity-based policy allows the states:StartExecution action"
            )),
        )

    refused = _refusal(lambda: scoped_sfn.start_execution(stateMachineArn=other, input="{}"))
    assert refused == denial(scoped_arn, other, refused[1]), (
        f"starting the machine the grant does not name gave {refused!r}"
    )

    refused = _refusal(lambda: misscoped_sfn.start_execution(stateMachineArn=granted, input="{}"))
    assert refused == denial(misscoped_arn, granted, refused[1]), (
        f"a StartExecution grant on the execution ARNs {granted_execs!r} gave {refused!r}"
    )

    # A start made after both refusals is listed on each machine; once it is, the list holds only the
    # permitted starts, so neither refused start ran.
    for label, machine, permitted in (("granted", granted, {first}), ("other", other, set())):
        control = sfn.start_execution(stateMachineArn=machine, input="{}")["executionArn"]
        seen = _listed(ctx, sfn, machine, control)
        assert seen == permitted | {control}, (
            f"the {label} machine lists {len(seen)} executions, expected {len(permitted) + 1}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
