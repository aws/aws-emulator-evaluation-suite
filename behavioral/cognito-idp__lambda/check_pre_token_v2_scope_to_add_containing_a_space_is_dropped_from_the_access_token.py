"""pre-token-v2-scope-to-add-containing-a-space-is-dropped-from-the-access-token."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-v2-scope-to-add-containing-a-space-is-dropped-from-the-access-token"
GROUP = "token-customization"
SERVICES = ["cognito-idp", "lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# One user is granted a dotted scope; the other the same words joined by a blank space, beside
# a second dotted scope in the same response.
_HANDLER = '''
def handler(event, context):
    if event["userName"].endswith("-blank"):
        wanted = ["inventory write", "inventory.read"]
    else:
        wanted = ["inventory.write"]
    event["response"] = {
        "claimsAndScopeOverrideDetails": {"accessTokenGeneration": {"scopesToAdd": wanted}}
    }
    return event
'''


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo`` and treats only ``missing`` codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drain_log_group(logs, name: str, quiet_s: float = 30.0, budget_s: float = 150.0) -> None:
    """Delete ``name`` until it stays absent for ``quiet_s``; raise past the budget.

    A function's buffered log stream can recreate the group some seconds after the function is gone.
    """
    deadline = time.monotonic() + budget_s
    quiet_since = time.monotonic()
    while time.monotonic() - quiet_since < quiet_s:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
            quiet_since = time.monotonic()
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
        time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("trigger.py", source)
    return buf.getvalue()


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A pre token generation trigger adds a scope without blank spaces to the access token, but
    a scope holding a blank space is left out, whole and split, while its dotted sibling is added.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    idp = ctx.client("cognito-idp")
    base = ctx.unique_name("sim2real-ptscope")

    role = f"{base}-role"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_EXEC)
    ctx.on_cleanup(
        _gone(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC_EXEC), "NoSuchEntity")
    )

    fn = f"{base}-fn"
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Role=role_arn,
                Handler="trigger.handler",
                Code={"ZipFile": _zip(_HANDLER)},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool = idp.create_user_pool(
        PoolName=f"{base}-pool",
        UserPoolTier="ESSENTIALS",
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaVersion": "V2_0", "LambdaArn": fn_arn}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    lam.add_permission(
        FunctionName=fn,
        StatementId="cognito-pre-token",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"],
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"{base}-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    password = "Tr1gger-Scope-Pw!" + base[-6:]
    for suffix in ("dotted", "blank"):
        name = f"{base}-{suffix}"
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=name, Password=password, Permanent=True
        )

    def sign_in(suffix: str):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": f"{base}-{suffix}", "PASSWORD": password},
        )

    granted = sign_in("dotted")["AuthenticationResult"]
    scopes = _claims(granted["AccessToken"])["scope"].split(" ")
    assert "inventory.write" in scopes, (
        f"the trigger's dotted scope is missing from the access token scope claim {scopes!r}"
    )
    assert "aws.cognito.signin.user.admin" in scopes, (
        f"adding a scope dropped the default admin scope; scope claim is {scopes!r}"
    )

    blank = _claims(sign_in("blank")["AuthenticationResult"]["AccessToken"])["scope"].split(" ")
    assert "inventory.read" in blank, (
        f"the dotted scope beside the blank-space one is missing from the scope claim {blank!r}"
    )
    leaked = sorted(set(blank) & {"inventory write", "inventory", "write"})
    assert leaked == [], f"the blank-space scope reached the scope claim as {leaked!r} in {blank!r}"
    assert sorted(blank) == ["aws.cognito.signin.user.admin", "inventory.read"], (
        f"the scope claim after a blank-space scopesToAdd entry was {blank!r}"
    )

    # The same trigger still serves the dotted scope to the other user afterwards.
    again = _claims(sign_in("dotted")["AuthenticationResult"]["AccessToken"])["scope"].split(" ")
    assert "inventory.write" in again, f"the second dotted sign-in granted {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
