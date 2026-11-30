"""pre-sign-up-trigger-at-zero-reserved-concurrency-rejected-until-released."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-sign-up-trigger-at-zero-reserved-concurrency-rejected-until-released"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Throttle-Gate-58!k"

_ADMIT_SOURCE = """
def handler(event, context):
    event["response"]["autoConfirmUser"] = True
    return event
"""


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("admit.py", source)
    return buf.getvalue()


def _refusal_of(call) -> dict:
    """The error ``call`` raises; a success raises too, quoting what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _missing_is_fine(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _admit_function(ctx, lam, iam) -> tuple:
    role = ctx.unique_name("sim2real-xsvc-admit-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_missing_is_fine(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-admit-fn-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="admit.handler",
                Code={"ZipFile": _zipped(_ADMIT_SOURCE)}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role that IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_missing_is_fine(lambda: lam.delete_function(FunctionName=name),
                                    "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    return name, arn


def _signed_up(cog, pool_id, client_id, user, *, retry_code: str):
    """SignUp, retried on ``retry_code`` while a Lambda setting propagates."""
    for attempt in range(10):
        try:
            return cog.sign_up(ClientId=client_id, Username=user, Password=_SECRET)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pre sign-up trigger whose function has zero reserved concurrency cannot run, so SignUp
    is refused and creates no user; releasing the reservation lets the same sign-up through.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_name, fn_arn = _admit_function(ctx, lam, ctx.client("iam"))

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-admit-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_missing_is_fine(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                                    "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-sign-up", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="admit-client",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    first = ctx.unique_name("first-")
    _signed_up(cog, pool_id, client_id, first, retry_code="UnexpectedLambdaException")
    admitted = cog.admin_get_user(UserPoolId=pool_id, Username=first)
    assert admitted["UserStatus"] == "CONFIRMED", (
        f"the trigger ran but the first user is {admitted['UserStatus']!r}, not auto-confirmed"
    )

    lam.put_function_concurrency(FunctionName=fn_name, ReservedConcurrentExecutions=0)
    held = lam.get_function_concurrency(FunctionName=fn_name)
    assert held.get("ReservedConcurrentExecutions") == 0, (
        f"the reservation reads back as {held!r}"
    )

    # The reservation reaches the invoke path eventually; until then a sign-up still runs the
    # trigger, so each attempt uses a fresh username until one is refused.
    error = None
    for attempt in range(10):
        late = ctx.unique_name("late-")
        try:
            cog.sign_up(ClientId=client_id, Username=late, Password=_SECRET)
        except ClientError as exc:
            error = exc.response["Error"]
            break
        time.sleep(min(2 ** attempt, 10))
    assert error is not None, "every sign-up ran the trigger after its concurrency was set to 0"
    assert error["Code"] == "UnexpectedLambdaException", (
        f"SignUp through a trigger that cannot run was refused with {error!r}"
    )
    assert error["Message"] == (
        "PreSignUp invocation failed due to error TooManyRequestsException."
    ), f"the refusal message was {error['Message']!r}"
    absent = _refusal_of(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=late))
    assert absent["Code"] == "UserNotFoundException", (
        f"the refused sign-up left a user behind: AdminGetUser gave {absent!r}"
    )

    lam.delete_function_concurrency(FunctionName=fn_name)
    _signed_up(cog, pool_id, client_id, late, retry_code=error["Code"])
    released = cog.admin_get_user(UserPoolId=pool_id, Username=late)
    assert released["UserStatus"] == "CONFIRMED", (
        f"after releasing the reservation the same sign-up produced {released['UserStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
