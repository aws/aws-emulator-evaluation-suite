"""get-tokens-from-refresh-token-forwards-client-metadata-to-pre-token-generation."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-tokens-from-refresh-token-forwards-client-metadata-to-pre-token-generation"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

SECRET = "Copper-Kettle-Fern-31!"

# Pre token generation copies the trigger source and the clientMetadata it was handed into ID
# token claims, and refuses to issue tokens when that map carries verdict=deny.
_TRIGGER_SRC = '''
import json


def handler(event, context):
    meta = event["request"].get("clientMetadata")
    if (meta or {}).get("verdict") == "deny":
        raise Exception("tokens withheld for ticket " + str(meta.get("ticket")))
    event["response"]["claimsOverrideDetails"] = {"claimsToAddOrOverride": {
        "probe_source": event["triggerSource"],
        "probe_meta": json.dumps(meta if meta is not None else "absent", sort_keys=True),
    }}
    return event
'''


def _zip_source(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _gone_ok(undo, *missing: str):
    """Cleanup callable: run ``undo`` and raise unless the error says the resource is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drain_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} still present after {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> dict:
    """The error body ``fn`` raises; an unexpected success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _jwt_claims(token: str) -> dict:
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _trigger_function(ctx) -> str:
    """Create the trigger function under a role of its own and return its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-xsvc-rtk-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-rtk-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source(_TRIGGER_SRC)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn_arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTokensFromRefreshToken hands its ClientMetadata to pre token generation, whose claims
    land in the refreshed ID token and whose refusal withholds the tokens.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetTokensFromRefreshToken.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _trigger_function(ctx)

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-rtk-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_gone_ok(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pretoken", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
        SourceAccount=ctx.account,
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreTokenGeneration": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-rtk-app-"),
        GenerateSecret=False, ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH",
                                                 "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-member-")
    cog.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=SECRET,
                                Permanent=True)

    first = cog.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": SECRET},
    )["AuthenticationResult"]
    refresh = first["RefreshToken"]
    claims = _jwt_claims(first["IdToken"])
    got = (claims.get("probe_source"), claims.get("probe_meta"))
    assert got == ("TokenGeneration_Authentication", json.dumps("absent")), (
        f"the sign-in ID token carried probe claims {got!r}"
    )

    # The refresh request's map reaches the trigger and comes back in the new ID token.
    ticket = str(int(time.time() * 1000))
    meta = {"verdict": "allow", "ticket": ticket}
    renewed = cog.get_tokens_from_refresh_token(
        ClientId=client_id, RefreshToken=refresh, ClientMetadata=meta,
    )["AuthenticationResult"]
    claims = _jwt_claims(renewed["IdToken"])
    got = (claims.get("probe_source"), claims.get("probe_meta"))
    want = ("TokenGeneration_RefreshTokens", json.dumps(meta, sort_keys=True))
    assert got == want, f"the refreshed ID token carried probe claims {got!r}, expected {want!r}"
    who = cog.get_user(AccessToken=renewed["AccessToken"])["Username"]
    assert who == user, f"GetUser for the refreshed token named {who!r}, expected {user!r}"

    # verdict=deny in the same map makes the trigger refuse; no tokens come back.
    err = _refusal(lambda: cog.get_tokens_from_refresh_token(
        ClientId=client_id, RefreshToken=refresh,
        ClientMetadata={"verdict": "deny", "ticket": ticket},
    ))
    got = (err["Code"], err["Message"])
    want = ("UserLambdaValidationException",
            f"PreTokenGeneration failed with error tokens withheld for ticket {ticket}.")
    assert got == want, f"the refused refresh answered {got!r}, expected {want!r}"

    # Without ClientMetadata the trigger is handed no map at all, and the refresh succeeds.
    again = cog.get_tokens_from_refresh_token(
        ClientId=client_id, RefreshToken=refresh,
    )["AuthenticationResult"]
    claims = _jwt_claims(again["IdToken"])
    got = (claims.get("probe_source"), claims.get("probe_meta"))
    want = ("TokenGeneration_RefreshTokens", json.dumps("absent"))
    assert got == want, f"a refresh without ClientMetadata carried probe claims {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
