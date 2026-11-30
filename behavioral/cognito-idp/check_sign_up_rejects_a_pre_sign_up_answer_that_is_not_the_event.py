"""sign-up-rejects-a-pre-sign-up-answer-that-is-not-the-event."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-rejects-a-pre-sign-up-answer-that-is-not-the-event"

SERVICES = ["cognito-idp"]
GROUP = "lambda-triggers"

# The trigger confirms every sign-up it answers, unless the caller's client metadata asks it to
# answer with plain text instead of the event object.
_TRIGGER = (
    "def handler(event, context):\n"
    "    meta = (event.get('request') or {}).get('clientMetadata') or {}\n"
    "    if meta.get('answer') == 'text':\n"
    "        return 'looks fine to me'\n"
    "    event['response']['autoConfirmUser'] = True\n"
    "    return event\n"
)
_PASSWORD = "Trigger-Example-7q!"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept returning for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    attempt = 0
    while True:
        attempt += 1
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip(_TRIGGER)}, Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or attempt >= 10:
                raise
            if _time_left(ctx) < delay + 60:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SignUp is refused with InvalidLambdaResponseException when its pre sign-up trigger answers
    with something other than the event, and no user is created; the trigger's well-formed answer
    to the same username confirms the user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SignUp.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cog = ctx.client("cognito-idp")

    role_name = ctx.unique_name("sim2real-behav-presignup-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-behav-presignup-")
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _create_function(ctx, lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-presignup-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: cog.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-presignup", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="presignup-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    # Positive control: the well-formed answer is honoured, so the user is confirmed at once.
    control_user = ctx.unique_name("control-")
    control = cog.sign_up(ClientId=client_id, Username=control_user, Password=_PASSWORD)
    assert control["UserConfirmed"] is True, (
        f"the trigger's autoConfirmUser answer was not applied to SignUp: {control!r}"
    )
    control_status = cog.admin_get_user(UserPoolId=pool_id, Username=control_user)["UserStatus"]
    assert control_status == "CONFIRMED", (
        f"control user status was {control_status!r}, expected 'CONFIRMED'"
    )

    # The one broken thing: the trigger answers with a string instead of the event object.
    refused_user = ctx.unique_name("refused-")
    got = _refusal(lambda: cog.sign_up(
        ClientId=client_id, Username=refused_user, Password=_PASSWORD,
        ClientMetadata={"answer": "text"},
    ))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"SignUp with a non-event trigger answer gave {got!r}"
    )

    absent = _refusal(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=refused_user))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up left a user behind; AdminGetUser gave {absent!r}"
    )

    # The same username signs up once the trigger answers with the event again.
    retried = cog.sign_up(ClientId=client_id, Username=refused_user, Password=_PASSWORD)
    assert retried["UserConfirmed"] is True, (
        f"the retried sign-up was not confirmed by the trigger: {retried!r}"
    )
    retried_user = cog.admin_get_user(UserPoolId=pool_id, Username=refused_user)
    assert retried_user["UserStatus"] == "CONFIRMED", (
        f"retried user status was {retried_user['UserStatus']!r}, expected 'CONFIRMED'"
    )
    sub = {a["Name"]: a["Value"] for a in retried_user["UserAttributes"]}.get("sub")
    assert sub == retried["UserSub"], (
        f"AdminGetUser sub {sub!r} differs from the SignUp UserSub {retried['UserSub']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
