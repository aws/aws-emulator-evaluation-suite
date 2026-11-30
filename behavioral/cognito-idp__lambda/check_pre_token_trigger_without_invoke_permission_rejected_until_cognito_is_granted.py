"""pre-token-trigger-without-invoke-permission-rejected-until-cognito-is-granted."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-without-invoke-permission-rejected-until-cognito-is-granted"
GROUP = "overly-permissive"
SERVICES = ["cognito-idp", "lambda"]

_TAG = "pre-token-no-permission"
_MARKER = "issued_through"
_MARKER_VALUE = "pre-token-hook"

_HANDLER = f'''
def handler(event, context):
    event["response"]["claimsOverrideDetails"] = {{
        "claimsToAddOrOverride": {{"{_MARKER}": "{_MARKER_VALUE}"}},
    }}
    return event
'''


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


def _payload(jwt: str) -> dict:
    """The decoded claims segment of a compact JWT."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"a JWT has three dot-separated segments, this one has {len(parts)}"
    segment = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(segment))


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            resp = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=5, MemorySize=128,
                Tags={"sim2real": _TAG},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return resp["FunctionArn"]


def _sign_in(cog, pool_id: str, client_id: str, username: str, password: str) -> dict:
    return cog.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the sign-in to be refused, but it returned {sorted(result)!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Sign-in through a pool whose pre token generation function never granted Cognito invoke
    permission is refused with no tokens, and succeeds through the trigger once it is granted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/troubleshooting.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-ptnp-fn-")
    role_name = ctx.unique_name("sim2real-ptnp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))

    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ptnp-pool-"), UserPoolTags={"sim2real": _TAG},
        LambdaConfig={"PreTokenGeneration": fn_arn},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="ptnp-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "martha.rivera"
    password = "Hw9%" + ctx.unique_name("pw").replace("-", "")[-16:] + "kK"
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    def sign_in():
        return _sign_in(cog, pool_id, client_id, username, password)

    # The function's resource policy is empty: nothing lets Cognito invoke it.
    code, message = _refusal(sign_in)
    assert code == "UnexpectedLambdaException", (
        f"sign-in with an un-invokable trigger gave {code!r}: {message!r}"
    )
    assert message == "PreTokenGeneration invocation failed due to error AccessDeniedException.", (
        f"the refusal's message was {message!r}"
    )

    user = cog.admin_get_user(UserPoolId=pool_id, Username=username)
    assert user["UserStatus"] == "CONFIRMED", (
        f"the refused sign-in left the user {user['UserStatus']!r}, expected CONFIRMED"
    )

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    # A new resource-policy statement may take a moment to apply; retry only the same refusal.
    tokens = None
    for attempt in range(10):
        try:
            tokens = sign_in()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    claims = _payload(tokens["IdToken"])
    assert claims.get(_MARKER) == _MARKER_VALUE, (
        f"once Cognito may invoke the trigger, the ID token's {_MARKER!r} is "
        f"{claims.get(_MARKER)!r}, expected {_MARKER_VALUE!r}"
    )
    assert claims.get("cognito:username") == username, (
        f"the ID token names user {claims.get('cognito:username')!r}, expected {username!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
