"""validate-definition-grant-scoped-to-state-machine-arns-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'validate-definition-grant-scoped-to-state-machine-arns-denied'
GROUP = 'authorization'
SERVICES = ['stepfunctions']

_VALID = {"StartAt": "Only", "States": {"Only": {"Type": "Pass", "End": True}}}
_DANGLING = {"StartAt": "Only", "States": {"Only": {"Type": "Pass", "Next": "Nowhere"}}}
_ACTION = "states:ValidateStateMachineDefinition"


def _guarded(undo, *gone: str):
    """Teardown that treats only the named not-found codes as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _while_code(code: str, call):
    """Run ``call`` until it stops raising ``code``: IAM changes take a while to reach callers."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop exhausted")


def _failure(call) -> tuple[str, str]:
    """``(code, message)`` the refused ``call`` raised; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _sfn_as(ctx, assumed: dict):
    keys = assumed["Credentials"]
    return ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })


def _policy(resources: list[str]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": [_ACTION, "states:DescribeStateMachine"],
        "Resource": resources,
    }]})


def _validating(ctx, sts, role_arn: str):
    """A fresh session on ``role_arn`` once it may call ValidateStateMachineDefinition."""
    sfn = _sfn_as(ctx, sts.assume_role(RoleArn=role_arn, RoleSessionName="validator"))
    sfn.validate_state_machine_definition(definition=json.dumps(_VALID))
    return sfn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateStateMachineDefinition is authorized against the Region's stateMachine:* ARN, so a
    grant on name-prefixed state machine ARNs is refused with AccessDeniedException naming it,
    while a grant on exactly that wildcard ARN, without Resource "*", lets the call validate.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_stepfunctions.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-sfnval-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))

    prefix = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:"
    scoped = [f"{prefix}{role}-*"]
    iam.put_role_policy(RoleName=role, PolicyName="validate", PolicyDocument=_policy(scoped))

    assumed = _while_code("AccessDenied", lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="validator"))
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/validator", (
        f"the assumed-role session ARN has an unexpected form: {session_arn!r}"
    )

    # The grant is live once a state machine ARN inside its scope is answered as missing
    # rather than denied; each attempt starts a new session so it carries the policy.
    absent_arn = f"{prefix}{role}-absent"
    holder = []

    def describe_absent():
        holder[:] = [_sfn_as(ctx, sts.assume_role(RoleArn=role_arn, RoleSessionName="validator"))]
        return holder[0].describe_state_machine(stateMachineArn=absent_arn)

    code, message = _failure(lambda: _while_code("AccessDeniedException", describe_absent))
    sfn = holder[0]
    missing = ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{absent_arn}'")
    assert (code, message) == missing, (
        f"DescribeStateMachine inside the granted scope gave {code!r}: {message!r}"
    )

    code, message = _failure(lambda: sfn.validate_state_machine_definition(
        definition=json.dumps(_VALID)))
    denial, _, pointer = message.partition(". Go to ")
    expected = (f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: "
                f"{prefix}* because no identity-based policy allows the {_ACTION} action")
    assert (code, denial) == ("AccessDeniedException", expected), (
        f"validating under a state-machine-scoped grant gave {code!r}: {denial!r}, "
        f"expected AccessDeniedException: {expected!r}"
    )
    assert re.fullmatch(
        r"\S+ for complete details, or call the GetRequestAuthorizationDetails API with the "
        r"following authorization id: [a-z0-9]+", pointer,
    ), f"the denial's trailing authorization pointer has an unexpected form: {pointer!r}"

    iam.put_role_policy(RoleName=role, PolicyName="validate", PolicyDocument=_policy([f"{prefix}*"]))
    # A session started after the policy change is the one that reliably carries it.
    sfn = _while_code("AccessDeniedException", lambda: _validating(ctx, sts, role_arn))
    ok = sfn.validate_state_machine_definition(definition=json.dumps(_VALID))
    assert (ok["result"], ok["diagnostics"]) == ("OK", []), (
        f"a valid definition under a stateMachine:* grant validated as {ok['result']!r} "
        f"with diagnostics {ok['diagnostics']!r}"
    )

    bad = sfn.validate_state_machine_definition(definition=json.dumps(_DANGLING))
    assert bad["result"] == "FAIL", (
        f"a Next naming a missing state validated as {bad['result']!r}: {bad['diagnostics']!r}"
    )
    found = sorted((d["severity"], d["code"], d["message"]) for d in bad["diagnostics"])
    assert found == [
        ("ERROR", "MISSING_END_STATE", "Workflow has no terminal state"),
        ("ERROR", "MISSING_TRANSITION_TARGET", "Missing 'Next' target: Nowhere"),
    ], f"the dangling Next produced diagnostics {bad['diagnostics']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
