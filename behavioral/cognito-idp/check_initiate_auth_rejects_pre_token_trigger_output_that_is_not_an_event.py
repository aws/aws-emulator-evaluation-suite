"""initiate-auth-rejects-pre-token-trigger-output-that-is-not-an-event."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-rejects-pre-token-trigger-output-that-is-not-an-event"
GROUP = "error-semantics"
SERVICES = ["cognito-idp", "lambda", "iam"]

_PASSWORD = "Gl4cier-Morning-77!"
_CLAIM = "shelf_label"
_CLAIM_VALUE = "north-wing"

# The pre token generation trigger answers a JSON array instead of the event it was handed.
_ARRAY_HANDLER = """
def handler(event, context):
    return ["not", "an", "event"]
"""

# The same trigger, corrected: it returns the event with one claim added to the ID token.
_EVENT_HANDLER = f"""
def handler(event, context):
    event["response"] = {{
        "claimsOverrideDetails": {{"claimsToAddOrOverride": {{"{_CLAIM}": "{_CLAIM_VALUE}"}}}}
    }}
    return event
"""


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
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("trigger.py", source)
    return buf.getvalue()


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _jwt_claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _create_function(lam, name: str, role_arn: str, source: str) -> str:
    """Create the function, retrying only while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="trigger.handler", Code={"ZipFile": _bundle(source)},
                Timeout=5, Tags={"sim2real": "pre-token-shape"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InitiateAuth fails with InvalidLambdaResponseException when the pre token generation trigger
    returns a JSON array, and the same sign-in issues tokens carrying its claim once it returns the event.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ptshape-"),
        UserPoolTags={"sim2real": "pre-token-shape"},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="reader-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "reader-one"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    def sign_in():
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )

    before = sign_in()["AuthenticationResult"]
    assert _jwt_claims(before["IdToken"]).get("cognito:username") == username, (
        f"sign-in without a trigger issued an ID token for {_jwt_claims(before['IdToken'])!r}"
    )

    role_name = ctx.unique_name("sim2real-ptshape-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "pre-token-shape"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-ptshape-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, role_arn, _ARRAY_HANDLER)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="user-pool-invoke", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool_arn,
    )

    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreTokenGeneration": fn_arn})
    wired = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("LambdaConfig", {})
    assert wired.get("PreTokenGeneration") == fn_arn, (
        f"the pool's LambdaConfig does not name the trigger after UpdateUserPool: {wired!r}"
    )

    refused = _refusal(sign_in)
    assert refused == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"sign-in through a trigger that returns an array answered {refused!r}"
    )

    lam.update_function_code(FunctionName=fn_name, ZipFile=_bundle(_EVENT_HANDLER))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    after = sign_in()["AuthenticationResult"]
    claims = _jwt_claims(after["IdToken"])
    assert claims.get(_CLAIM) == _CLAIM_VALUE, (
        f"the corrected trigger's claim {_CLAIM!r} is missing from the ID token: {claims!r}"
    )
    assert claims.get("cognito:username") == username, (
        f"the ID token after the fix names {claims.get('cognito:username')!r}, not {username!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
