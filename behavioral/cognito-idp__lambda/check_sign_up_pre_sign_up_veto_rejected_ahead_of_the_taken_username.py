"""sign-up-pre-sign-up-veto-rejected-ahead-of-the-taken-username."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-pre-sign-up-veto-rejected-ahead-of-the-taken-username"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_VETO_SOURCE = '''
def handler(event, context):
    if event["request"]["userAttributes"].get("nickname") == "vetoed":
        raise Exception("that nickname is reserved")
    event["response"]["autoConfirmUser"] = True
    return event
'''

_PASSWORD = "Tidepool7Lantern!"
_TAKEN = ("UsernameExistsException", "User already exists")
_VETO = ("UserLambdaValidationException", "PreSignUp failed with error that nickname is reserved.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("veto.py", source)
    return buf.getvalue()


def _role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    managed = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed),
                             "NoSuchEntity"))
    return arn


def _veto_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="veto.handler",
                Code={"ZipFile": _package(_VETO_SOURCE)}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _profile(idp, pool_id: str, username: str) -> tuple[str, str | None]:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    return user["UserStatus"], attrs.get("nickname")


def _sign_up(idp, client_id: str, username: str, nickname: str):
    return idp.sign_up(ClientId=client_id, Username=username, Password=_PASSWORD,
                       UserAttributes=[{"Name": "nickname", "Value": nickname}])


@tags("axis:precedence", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """SignUp of a taken username is refused with UsernameExistsException, but a pre sign-up veto
    of the attributes sent is returned ahead of it; the existing user is left unchanged either way.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-veto-")

    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-veto-role-"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _veto_function(ctx, lam, fn_name, role_arn)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-veto-pool-"),
        LambdaConfig={"PreSignUp": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="cognito-veto",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="veto-client",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    holder = ctx.unique_name("sim2real-holder-")
    newcomer = ctx.unique_name("sim2real-newcomer-")

    out = _sign_up(idp, client_id, holder, "original")
    assert out["UserConfirmed"] is True, (
        f"the trigger auto-confirms an allowed nickname; UserConfirmed={out['UserConfirmed']!r}"
    )
    assert _profile(idp, pool_id, holder) == ("CONFIRMED", "original"), (
        f"the first sign-up stored {_profile(idp, pool_id, holder)!r}"
    )

    # The veto alone refuses a fresh username, so it is live on this pool.
    got = _refusal(lambda: _sign_up(idp, client_id, newcomer, "vetoed"))
    assert got == _VETO, f"a vetoed nickname on a free username gave {got!r}"
    got = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=newcomer))
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"the vetoed sign-up left a user behind: {got!r}"
    )

    got = _refusal(lambda: _sign_up(idp, client_id, holder, "replacement"))
    assert got == _TAKEN, f"re-registering the taken username gave {got!r}"
    # A taken username and a vetoed nickname together: the trigger's refusal is the one returned.
    got = _refusal(lambda: _sign_up(idp, client_id, holder, "vetoed"))
    assert got == _VETO, (
        f"a taken username with a vetoed nickname gave {got!r}, expected the trigger's {_VETO!r} "
        f"rather than {_TAKEN!r}"
    )
    assert _profile(idp, pool_id, holder) == ("CONFIRMED", "original"), (
        f"refused sign-ups changed the existing user to {_profile(idp, pool_id, holder)!r}"
    )

    # Freeing the username makes the same allowed sign-up succeed.
    idp.admin_delete_user(UserPoolId=pool_id, Username=holder)
    out = _sign_up(idp, client_id, holder, "replacement")
    assert out["UserConfirmed"] is True, f"re-registration reported {out['UserConfirmed']!r}"
    assert _profile(idp, pool_id, holder) == ("CONFIRMED", "replacement"), (
        f"the re-registered user reads {_profile(idp, pool_id, holder)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
