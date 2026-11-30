"""v1-pre-token-trigger-object-claim-value-rejected-until-the-trigger-is-v2."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "v1-pre-token-trigger-object-claim-value-rejected-until-the-trigger-is-v2"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Claim-Shape-Pw7!"
_OBJECT = {"tone": "teal", "depth": 2}

# The claim value depends on the username's first segment; the response container follows the
# event version Cognito sends.
_HANDLER = r'''
def handler(event, context):
    kind = event["userName"].split("-")[0]
    value = {"text": "teal", "number": 7, "object": {"tone": "teal", "depth": 2}}[kind]
    claims = {"shade": value}
    if str(event.get("version")) == "1":
        event["response"] = {"claimsOverrideDetails": {"claimsToAddOrOverride": claims}}
    else:
        event["response"] = {"claimsAndScopeOverrideDetails": {
            "idTokenGeneration": {"claimsToAddOrOverride": claims}}}
    return event
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 3, attempts: int = 10) -> None:
    """Delete ``name`` until several consecutive reads find it absent; raise if it keeps returning."""
    absent = 0
    for _ in range(attempts):
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
            if absent >= reads:
                return
        time.sleep(2)
    raise RuntimeError(f"log group {name!r} still present after {attempts} reads")


def _jwt_claims(token: str) -> dict:
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _trigger_function(ctx) -> str:
    """A Python function the pool invokes as its pre token generation trigger; returns its ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-ptv1obj-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("trigger.py", _HANDLER)
    name = ctx.unique_name("sim2real-ptv1obj-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="trigger.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _sign_in(idp, pool_id, client_id, username):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]


def _first_sign_in(idp, pool_id, client_id, username):
    """Sign in, waiting out the invoke permission's propagation to the pool."""
    for attempt in range(8):
        try:
            return _sign_in(idp, pool_id, client_id, username)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 7:
                raise
            time.sleep(2)
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the sign-in to be refused, but it returned {sorted(result)!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A V1_0 pre token trigger may add string claims (a number arrives as its string) but an
    object value fails sign-in with InvalidLambdaResponseException; once the trigger is V2_0 the
    same sign-in succeeds and the ID token carries the object.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _trigger_function(ctx)

    def trigger(version):
        return {"PreTokenGenerationConfig": {"LambdaArn": fn_arn, "LambdaVersion": version}}

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ptv1obj-pool-"), UserPoolTier="ESSENTIALS",
        LambdaConfig=trigger("V1_0"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="claims-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )

    users = {}
    for kind in ("text", "number", "object"):
        username = f"{kind}-member"
        idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                    Permanent=True)
        users[kind] = username

    text_id = _jwt_claims(_first_sign_in(idp, pool_id, client_id, users["text"])["IdToken"])
    assert text_id.get("shade") == "teal", (
        f"V1_0 string claim: ID token shade is {text_id.get('shade')!r}, expected 'teal'")
    number_id = _jwt_claims(_sign_in(idp, pool_id, client_id, users["number"])["IdToken"])
    assert number_id.get("shade") == "7", (
        f"V1_0 number claim: ID token shade is {number_id.get('shade')!r}, expected the string '7'")

    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, users["object"]))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"V1_0 object claim value: sign-in answered {got!r}")

    status = idp.admin_get_user(UserPoolId=pool_id, Username=users["object"])["UserStatus"]
    assert status == "CONFIRMED", (
        f"the refused sign-in changed the user's status to {status!r}, expected CONFIRMED")

    idp.update_user_pool(UserPoolId=pool_id, UserPoolTier="ESSENTIALS",
                         LambdaConfig=trigger("V2_0"))
    version = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"][
        "PreTokenGenerationConfig"]["LambdaVersion"]
    assert version == "V2_0", f"trigger version after the update is {version!r}, expected V2_0"

    object_id = _jwt_claims(_sign_in(idp, pool_id, client_id, users["object"])["IdToken"])
    assert object_id.get("shade") == _OBJECT, (
        f"V2_0 object claim: ID token shade is {object_id.get('shade')!r}, expected {_OBJECT!r}")
    assert object_id.get("cognito:username") == users["object"], (
        f"ID token names user {object_id.get('cognito:username')!r}, expected {users['object']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
