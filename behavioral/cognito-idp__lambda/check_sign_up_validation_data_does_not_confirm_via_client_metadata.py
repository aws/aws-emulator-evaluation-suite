"""sign-up-validation-data-does-not-confirm-via-client-metadata."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-validation-data-does-not-confirm-via-client-metadata"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp", "lambda"]

# The trigger confirms a sign-up only when clientMetadata equals the exact map it was configured
# with and the call is a self-service SignUp, so a confirmed user proves the map arrived intact.
_HANDLER = """
import json, os

def handler(event, context):
    expected = json.loads(os.environ["EXPECTED_METADATA"])
    got = event["request"].get("clientMetadata") or {}
    event["response"]["autoConfirmUser"] = (
        event.get("triggerSource") == "PreSignUp_SignUp" and got == expected
    )
    return event
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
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
    """Delete log group ``name`` until consecutive reads find it absent; raise when it keeps returning."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _delete_role(iam, role: str) -> None:
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, expected: dict) -> str:
    """Create the trigger, retrying only while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=10, Tags={"sim2real": CHECK},
                Environment={"Variables": {"EXPECTED_METADATA": json.dumps(expected)}},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _assert_shapes(ctx, *, role: str, role_arn: str, fn: str, fn_arn: str, pool: dict,
                   client_id: str) -> None:
    """Each identifier the setup created has its documented form in this Region and account."""
    region, account = re.escape(ctx.region), ctx.account
    expected = {
        "role ARN": (rf"arn:aws[a-z-]*:iam::{account}:role/{re.escape(role)}", role_arn),
        "FunctionArn": (rf"arn:aws[a-z-]*:lambda:{region}:{account}:function:{re.escape(fn)}",
                        fn_arn),
        "user pool Id": (rf"{region}_[0-9a-zA-Z]+", pool["Id"]),
        "user pool Arn": (rf"arn:aws[a-z-]*:cognito-idp:{region}:{account}:userpool/"
                          rf"{re.escape(pool['Id'])}", pool["Arn"]),
        "ClientId": (r"[a-z0-9]{1,128}", client_id),
    }
    off = sorted(k for k, (shape, value) in expected.items() if not re.fullmatch(shape, value))
    assert not off, f"identifiers not in their documented form: {off!r}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:e2e",
      "concern:negative-classes", "dp:api", "plane:data",
                                            "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """The pre sign-up trigger reads SignUp ValidationData apart from ClientMetadata: the same map sent
    as ValidationData leaves the user unconfirmed and its sign-in refused, while the twin sent as
    ClientMetadata is confirmed and signs in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    """
    idp, lam = ctx.client("cognito-idp"), ctx.client("lambda")
    iam, logs = ctx.client("iam"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-presignup-vdata-")
    role = ctx.unique_name("sim2real-xsvc-presignup-vdata-")
    metadata = {"invite": uuid.uuid4().hex, "plan": "trial"}

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn, metadata)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-presignup-vdata-"),
        LambdaConfig={"PreSignUp": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="cognito-presignup", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
        SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    _assert_shapes(ctx, role=role, role_arn=role_arn, fn=fn, fn_arn=fn_arn, pool=pool,
                   client_id=client_id)
    as_list = [{"Name": k, "Value": v} for k, v in metadata.items()]

    control = "control-" + uuid.uuid4().hex[:12]
    control_pw = "Pw-" + uuid.uuid4().hex + "aA1!"
    ok = idp.sign_up(ClientId=client_id, Username=control, Password=control_pw,
                     ClientMetadata=dict(metadata))
    assert ok["UserConfirmed"] is True, (
        f"the ClientMetadata twin was not confirmed: UserConfirmed={ok['UserConfirmed']!r}"
    )
    tokens = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": control, "PASSWORD": control_pw},
    )["AuthenticationResult"]
    assert "AccessToken" in tokens, f"the confirmed twin's sign-in returned {sorted(tokens)!r}"

    held = "held-" + uuid.uuid4().hex[:12]
    held_pw = "Pw-" + uuid.uuid4().hex + "aA1!"
    signed = idp.sign_up(ClientId=client_id, Username=held, Password=held_pw,
                         ValidationData=as_list)
    assert signed["UserConfirmed"] is False, (
        f"the map sent only as ValidationData confirmed the user: "
        f"UserConfirmed={signed['UserConfirmed']!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=held)["UserStatus"]
    assert status == "UNCONFIRMED", f"AdminGetUser reports {status!r} for the held user"

    refused = _error(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": held, "PASSWORD": held_pw},
    ))
    assert refused == ("UserNotConfirmedException", "User is not confirmed."), (
        f"the unconfirmed user's sign-in answered {refused!r}"
    )
    attrs = {a["Name"] for a in idp.admin_get_user(UserPoolId=pool_id,
                                                   Username=held)["UserAttributes"]}
    assert not attrs & {"invite", "plan", "custom:invite", "custom:plan"}, (
        f"ValidationData must not become user attributes; attributes were {sorted(attrs)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
