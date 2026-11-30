"""pre-token-claim-both-overridden-and-suppressed-carries-the-override."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-claim-both-overridden-and-suppressed-carries-the-override"
GROUP = "token-customization"
SERVICES = ["cognito-idp", "lambda"]

_TAG = "pre-token-suppress-wins"
_ORIGINAL_SURNAME = "Doe"
_REPLACED_SURNAME = "Roe"
_EXTRA_CLAIM = "loyalty_band"
_EXTRA_VALUE = "amber"
_GIVEN_NAME = "Jane"

_HANDLER = f'''
def handler(event, context):
    event["response"]["claimsOverrideDetails"] = {{
        "claimsToAddOrOverride": {{
            "family_name": {_REPLACED_SURNAME!r},
            "{_EXTRA_CLAIM}": "{_EXTRA_VALUE}",
        }},
        "claimsToSuppress": ["family_name", "given_name"],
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pre token generation trigger that both overrides and suppresses one claim issues the
    override value in the ID token, while a claim it only suppresses is left out.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-ptsw-fn-")
    role_name = ctx.unique_name("sim2real-ptsw-role-")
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
        PoolName=ctx.unique_name("sim2real-ptsw-pool-"), UserPoolTags={"sim2real": _TAG},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="ptsw-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "jane.doe"
    password = "Tq7!" + ctx.unique_name("pw").replace("-", "")[-16:] + "zZ"
    cog.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "family_name", "Value": _ORIGINAL_SURNAME},
            {"Name": "given_name", "Value": _GIVEN_NAME},
        ],
    )
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    # Without a trigger the attribute reaches the ID token, so its later absence is the trigger's.
    baseline = _payload(_sign_in(cog, pool_id, client_id, username, password)["IdToken"])
    assert baseline.get("family_name") == _ORIGINAL_SURNAME, (
        f"before the trigger, the ID token family_name was {baseline.get('family_name')!r}, "
        f"expected {_ORIGINAL_SURNAME!r}"
    )
    assert baseline.get("given_name") == _GIVEN_NAME, (
        f"before the trigger, the ID token given_name was {baseline.get('given_name')!r}, "
        f"expected {_GIVEN_NAME!r}"
    )
    assert _EXTRA_CLAIM not in baseline, (
        f"before the trigger, the ID token already carried {_EXTRA_CLAIM!r}: {baseline!r}"
    )

    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreTokenGeneration": fn_arn})
    configured = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("LambdaConfig", {})
    assert configured.get("PreTokenGeneration") == fn_arn, (
        f"the pool's PreTokenGeneration is {configured.get('PreTokenGeneration')!r}, "
        f"not the function that was attached"
    )

    tokens = _sign_in(cog, pool_id, client_id, username, password)
    claims = _payload(tokens["IdToken"])
    assert claims.get(_EXTRA_CLAIM) == _EXTRA_VALUE, (
        f"the claim the trigger only added is {claims.get(_EXTRA_CLAIM)!r} in the ID token, "
        f"expected {_EXTRA_VALUE!r}; the trigger's response was not applied"
    )
    assert "given_name" not in claims, (
        f"given_name was only suppressed, so it must be absent, "
        f"but the ID token carries {claims.get('given_name')!r}"
    )
    # The override is applied even though the same response also lists the claim to suppress.
    assert claims.get("family_name") == _REPLACED_SURNAME, (
        f"family_name was both overridden and suppressed; the ID token carries "
        f"{claims.get('family_name')!r}, expected the override {_REPLACED_SURNAME!r}"
    )
    assert claims.get("cognito:username") == username, (
        f"the ID token names user {claims.get('cognito:username')!r}, expected {username!r}"
    )

    # Suppression edits the token only; the stored attribute is untouched.
    user = cog.admin_get_user(UserPoolId=pool_id, Username=username)
    stored = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    assert stored.get("family_name") == _ORIGINAL_SURNAME, (
        f"the stored family_name became {stored.get('family_name')!r}, "
        f"expected it to stay {_ORIGINAL_SURNAME!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
