"""pre-token-claim-with-cognito-prefix-is-left-out-while-the-unprefixed-claim-is-issued."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-claim-with-cognito-prefix-is-left-out-while-the-unprefixed-claim-is-issued"
GROUP = "token-customization"
SERVICES = ["cognito-idp", "lambda"]

_TAG = "pre-token-cognito-prefix"
_RESERVED_CLAIM = "cognito:tier"
_PLAIN_CLAIM = "tier"
_TIER = "gold"

# The claim name comes from the environment so the same code adds either claim.
_HANDLER = '''
import os


def handler(event, context):
    event["response"]["claimsOverrideDetails"] = {
        "claimsToAddOrOverride": {
            os.environ["CLAIM_NAME"]: "gold",
            "requested_claim": os.environ["CLAIM_NAME"],
        },
    }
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
                Environment={"Variables": {"CLAIM_NAME": _PLAIN_CLAIM}},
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A claim with the reserved cognito: prefix that a pre token generation trigger adds is left
    out of the issued ID token, while the same trigger's unprefixed claim of that value is issued.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-ptcp-fn-")
    role_name = ctx.unique_name("sim2real-ptcp-role-")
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
        PoolName=ctx.unique_name("sim2real-ptcp-pool-"), UserPoolTags={"sim2real": _TAG},
        LambdaConfig={"PreTokenGeneration": fn_arn},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="ptcp-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "richard.roe"
    password = "Hw9%" + ctx.unique_name("pw").replace("-", "")[-16:] + "kK"
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    def sign_in():
        return _sign_in(cog, pool_id, client_id, username, password)

    # A new resource-policy statement may take a moment to apply; retry only that refusal.
    tokens = None
    for attempt in range(10):
        try:
            tokens = sign_in()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    control = _payload(tokens["IdToken"])
    assert control.get(_PLAIN_CLAIM) == _TIER, (
        f"the unprefixed claim is {control.get(_PLAIN_CLAIM)!r} in the ID token, expected {_TIER!r}"
    )

    lam.update_function_configuration(
        FunctionName=fn_name, Environment={"Variables": {"CLAIM_NAME": _RESERVED_CLAIM}}
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    claims = _payload(sign_in()["IdToken"])
    # The echo proves the reconfigured handler produced this token.
    assert claims.get("requested_claim") == _RESERVED_CLAIM, (
        f"the token's requested_claim is {claims.get('requested_claim')!r}, expected "
        f"{_RESERVED_CLAIM!r}; the reconfigured trigger did not produce it"
    )
    assert _RESERVED_CLAIM not in claims, (
        f"a cognito:-prefixed claim cannot be added, yet the ID token carries "
        f"{_RESERVED_CLAIM!r} = {claims.get(_RESERVED_CLAIM)!r}"
    )
    assert _PLAIN_CLAIM not in claims, (
        f"the trigger no longer adds {_PLAIN_CLAIM!r}, yet the ID token still carries it"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
