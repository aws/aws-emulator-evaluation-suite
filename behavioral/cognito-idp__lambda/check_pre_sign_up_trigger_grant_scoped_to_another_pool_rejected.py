"""pre-sign-up-trigger-grant-scoped-to-another-pool-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-sign-up-trigger-grant-scoped-to-another-pool-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

SECRET = "Slate-Orchard-Rain-64!"

# The trigger auto-confirms every sign-up, so a confirmed user proves it was invoked.
_TRIGGER_SRC = '''
def handler(event, context):
    event["response"]["autoConfirmUser"] = True
    return event
'''


def _zip_source(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _gone_ok(undo, *missing: str):
    """Cleanup callable: run ``undo`` and raise unless the error says the resource is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drain_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} still present after {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> dict:
    """The error body ``fn`` raises; an unexpected success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _trigger_function(ctx) -> str:
    """Create the trigger function under a role of its own and return its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-xsvc-gsp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-gsp-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source(_TRIGGER_SRC)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn_arn


def _pool_with_trigger(ctx, cog, fn_arn) -> tuple[str, str, str]:
    """A user pool whose pre sign-up trigger is ``fn_arn``: (pool id, pool ARN, app client id)."""
    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-gsp-pool-"),
        LambdaConfig={"PreSignUp": fn_arn}, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_gone_ok(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-gsp-app-"),
        GenerateSecret=False, ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH",
                                                 "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    return pool_id, pool["Arn"], client_id


def _grant(ctx, lam, fn_arn, sid: str, pool_arn: str) -> None:
    lam.add_permission(
        FunctionName=fn_arn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool_arn, SourceAccount=ctx.account,
    )


def _sign_up_after_grant(cog, client_id: str, username: str) -> dict:
    """SignUp in a pool whose trigger grant was just added, retried while the grant propagates."""
    for attempt in range(8):
        try:
            return cog.sign_up(ClientId=client_id, Username=username, Password=SECRET)
        except ClientError as exc:
            # A new grant reaches the invoke path after a short propagation delay.
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda grant whose SourceArn names one user pool does not let a second pool invoke the
    same function as its pre sign-up trigger: that pool's SignUp is refused and creates no user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _trigger_function(ctx)
    granted_id, granted_arn, granted_client = _pool_with_trigger(ctx, cog, fn_arn)
    other_id, other_arn, other_client = _pool_with_trigger(ctx, cog, fn_arn)
    _grant(ctx, lam, fn_arn, "cognito-granted-pool", granted_arn)

    # Control: the granted pool's trigger runs and auto-confirms the user.
    first = ctx.unique_name("sim2real-granted-")
    out = _sign_up_after_grant(cog, granted_client, first)
    assert out["UserConfirmed"] is True, (
        f"SignUp in the granted pool gave UserConfirmed={out['UserConfirmed']!r}, expected True"
    )
    status = cog.admin_get_user(UserPoolId=granted_id, Username=first)["UserStatus"]
    assert status == "CONFIRMED", f"the granted pool's user is {status!r}, expected CONFIRMED"

    # The other pool is not named by any grant: its SignUp is refused.
    blocked = ctx.unique_name("sim2real-ungranted-")
    err = _refusal(lambda: cog.sign_up(ClientId=other_client, Username=blocked, Password=SECRET))
    got = (err["Code"], err["Message"])
    want = ("UnexpectedLambdaException",
            "PreSignUp invocation failed due to error AccessDeniedException.")
    assert got == want, f"SignUp in the ungranted pool answered {got!r}, expected {want!r}"
    missing = _refusal(lambda: cog.admin_get_user(UserPoolId=other_id, Username=blocked))
    got = (missing["Code"], missing["Message"])
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up left a user behind: AdminGetUser answered {got!r}"
    )

    # Restore: grant the second pool too; the identical SignUp then succeeds.
    _grant(ctx, lam, fn_arn, "cognito-second-pool", other_arn)
    out = _sign_up_after_grant(cog, other_client, blocked)
    assert out["UserConfirmed"] is True, (
        f"SignUp after granting the second pool gave UserConfirmed={out['UserConfirmed']!r}"
    )
    status = cog.admin_get_user(UserPoolId=other_id, Username=blocked)["UserStatus"]
    assert status == "CONFIRMED", f"the second pool's user is {status!r}, expected CONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
