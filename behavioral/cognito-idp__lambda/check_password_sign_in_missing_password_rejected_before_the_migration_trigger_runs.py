"""password-sign-in-missing-password-rejected-before-the-migration-trigger-runs."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-sign-in-missing-password-rejected-before-the-migration-trigger-runs"
GROUP = "user-migration"
SERVICES = ["cognito-idp", "lambda"]

_TAG = {"sim2real": "password-sign-in-missing-password"}

# The trigger migrates any unknown username it is asked about, whatever password arrives, and
# stamps the profile with the trigger source, so a created user proves the trigger ran.
_HANDLER = """
def handler(event, context):
    source = event["triggerSource"]
    if source == "UserMigration_Authentication":
        event["response"]["userAttributes"] = {
            "nickname": "legacy-" + source,
            "email": event["userName"] + "@example.com",
            "email_verified": "true",
        }
        event["response"]["finalUserStatus"] = "CONFIRMED"
        event["response"]["messageAction"] = "SUPPRESS"
        return event
    raise Exception("unexpected trigger source " + source)
"""


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a call that must be refused; a success raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger function, retrying only while the new role cannot yet be assumed."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip_handler()}, Timeout=10,
                Tags=_TAG,
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """USER_PASSWORD_AUTH without PASSWORD (or USERNAME) is refused before the UserMigration trigger
    is consulted, so the unknown user is not migrated; with both, the trigger creates and signs it in.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-migr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    # No permissions: the handler only shapes its reply and writes nothing anywhere.
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-migr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-migr-pool-"),
        LambdaConfig={"UserMigration": fn_arn},
        UserPoolTags=_TAG,
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="cognito-user-migration", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="migration-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("legacy-")
    password = "Legacy-Passw0rd!x"

    def sign_in(params: dict):
        return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters=params)

    no_password = _refusal(lambda: sign_in({"USERNAME": username}))
    assert no_password == ("InvalidParameterException", "Missing required parameter PASSWORD"), (
        f"sign-in without PASSWORD answered {no_password!r}")
    no_username = _refusal(lambda: sign_in({"PASSWORD": password}))
    assert no_username == ("InvalidParameterException", "Missing required parameter USERNAME"), (
        f"sign-in without USERNAME answered {no_username!r}")

    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=username))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"after the refused sign-ins the unknown user read back as {absent!r}; "
        "the migration trigger must not have run")

    tokens = sign_in({"USERNAME": username, "PASSWORD": password}).get("AuthenticationResult")
    assert tokens and tokens.get("AccessToken") and tokens.get("IdToken"), (
        f"the complete sign-in returned no tokens: {sorted(tokens or {})!r}")

    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    assert user["UserStatus"] == "CONFIRMED", f"migrated user status {user['UserStatus']!r}"
    assert attrs.get("nickname") == "legacy-UserMigration_Authentication", (
        f"migrated profile nickname {attrs.get('nickname')!r}, expected the trigger's stamp")
    assert attrs.get("email") == f"{username}@example.com", (
        f"migrated profile email {attrs.get('email')!r}")

    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, f"the issued access token belongs to {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
