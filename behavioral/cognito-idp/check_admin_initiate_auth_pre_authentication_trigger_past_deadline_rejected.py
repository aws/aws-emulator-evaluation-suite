"""admin-initiate-auth-pre-authentication-trigger-past-deadline-rejected."""
from __future__ import annotations

import io
import json
import re
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-pre-authentication-trigger-past-deadline-rejected"
GROUP = "trigger-response-validation"
SERVICES = ["cognito-idp"]

# The trigger lets every sign-in through; it answers late only for a user whose name marks it slow.
_SOURCE = """
import time

def handler(event, context):
    if event.get("userName", "").endswith("-slow"):
        time.sleep(9)
    return event
"""


def _denied(call):
    """Return (code, message) of the refusal ``call`` raises; a success is reported as a failure."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    outcome.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered keys {sorted(outcome)!r}")


def _undo(action, *gone_codes):
    """Cleanup wrapper: run ``action``; only the named not-found codes count as already gone."""

    def cleanup():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _drain_log_group(logs, group, *, quiet_reads=3, pause_s=2.0, limit_s=90.0):
    """Delete ``group`` until it stays absent for ``quiet_reads`` reads in a row; raise past ``limit_s``."""
    stop = time.monotonic() + limit_s
    quiet = 0
    while quiet < quiet_reads:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group} still reappeared after {limit_s}s")
            time.sleep(pause_s)


def _trigger(ctx):
    """Deploy the pre-authentication function under a role with no permissions; returns its ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-behav-cip-preauth-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("gate.py", _SOURCE)
    fn_name = ctx.unique_name("sim2real-behav-cip-preauth-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn_name}"))
    # Lambda refuses a role it cannot assume yet; retry only that refusal, a bounded number of times.
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Handler="gate.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=20, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(1.5 * (attempt + 1), 10.0))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn_name)}",
                        fn_arn), "CreateFunction returned an ARN that is not this function's"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pre-authentication trigger that answers past Cognito's five-second deadline fails
    AdminInitiateAuth with UnexpectedLambdaException and issues no tokens, while a user it answers
    promptly for signs in through the same trigger.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _trigger(ctx)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-preauth-pool-"),
        LambdaConfig={"PreAuthentication": fn_arn}, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id ({len(pool_id)} chars) is not '<region>_<alphanumerics>'"
    )
    lam.add_permission(
        FunctionName=fn_arn, StatementId="pool-pre-auth", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="server-side-login",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"the client id ({len(client_id)} chars) is malformed"

    stem = ctx.unique_name("sim2real-preauth-")
    prompt_user, slow_user = f"{stem}-quick", f"{stem}-slow"
    password = "Pa5#" + secrets.token_hex(10)
    for name in (prompt_user, slow_user):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=password, Permanent=True)

    def sign_in(name):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )

    def owner(answer):
        return idp.get_user(AccessToken=answer["AuthenticationResult"]["AccessToken"])["Username"]

    # Positive control: the trigger answers at once for this user and the sign-in issues its tokens.
    assert owner(sign_in(prompt_user)) == prompt_user, "the control sign-in's token belongs to a different user"

    got = _denied(lambda: sign_in(slow_user))
    assert got == (
        "UnexpectedLambdaException",
        "PreAuthentication invocation failed due to error Socket timeout while invoking Lambda function.",
    ), f"a sign-in whose pre-authentication trigger answers past the deadline gave {got!r}"
    record = idp.admin_get_user(UserPoolId=pool_id, Username=slow_user)
    assert (record["UserStatus"], record["Enabled"]) == ("CONFIRMED", True), (
        f"after the failed sign-in the slow user reads {record['UserStatus']!r}, enabled={record['Enabled']!r}"
    )

    # The trigger itself still works: the prompt user signs in again after the timeout.
    assert owner(sign_in(prompt_user)) == prompt_user, "after the timeout the control token names someone else"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
