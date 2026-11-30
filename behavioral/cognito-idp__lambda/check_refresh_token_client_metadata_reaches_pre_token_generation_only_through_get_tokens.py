"""refresh-token-client-metadata-reaches-pre-token-generation-only-through-get-tokens."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-client-metadata-reaches-pre-token-generation-only-through-get-tokens"
GROUP = "trigger-payload"
SERVICES = ["cognito-idp", "lambda"]

# Pre token generation (v1) handler: copies the clientMetadata it was handed into an ID token claim.
_HANDLER = '''
import json

def handler(event, context):
    seen = (event.get("request") or {}).get("clientMetadata") or {}
    event["response"] = {
        "claimsOverrideDetails": {
            "claimsToAddOrOverride": {
                "meta_seen": json.dumps(seen, sort_keys=True),
                "source_seen": event.get("triggerSource", ""),
            }
        }
    }
    return event
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _guarded(undo, *gone: str):
    """Cleanup wrapper: the resource's own not-found codes mean done, anything else raises."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _drain_log_group(logs, name: str) -> None:
    """Deletes the function's log group until three reads in a row no longer find it."""
    deadline = time.monotonic() + 120
    clean = 0
    while clean < 3:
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
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for 120 s")
            time.sleep(2)


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Creates the function, retrying while the new role is not yet assumable by Lambda."""
    pause = 1.0
    for attempt in range(10):
        try:
            out = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source(_HANDLER)},
                Timeout=5, Tags={"sim2real": CHECK},
            )
            return out["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTokensFromRefreshToken hands its ClientMetadata to the pre token generation trigger,
    while a REFRESH_TOKEN_AUTH AdminInitiateAuth with the same map hands the trigger none.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-rft-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-rft-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-rft-pool-"),
        LambdaConfig={"PreTokenGeneration": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="cognito-trigger", Action="lambda:InvokeFunction",
                       Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"])

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-rft-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    marker = ctx.unique_name("r-")
    password = "Tg4%" + marker + "-Wd"
    user = "refreshing-user"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)
    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]
    refresh = signed_in["RefreshToken"]
    base = _claims(signed_in["IdToken"])
    assert (base.get("source_seen"), base.get("meta_seen")) == ("TokenGeneration_Authentication", "{}"), (
        f"sign-in token carried trigger claims {base.get('source_seen')!r}, {base.get('meta_seen')!r}"
    )

    sent = {"refresh-marker": marker, "channel": "get-tokens"}
    renewed = idp.get_tokens_from_refresh_token(
        RefreshToken=refresh, ClientId=client_id, ClientMetadata=sent,
    )["AuthenticationResult"]
    via_get = _claims(renewed["IdToken"])
    assert via_get.get("source_seen") == "TokenGeneration_RefreshTokens", (
        f"GetTokensFromRefreshToken token carried trigger source {via_get.get('source_seen')!r}"
    )
    assert via_get.get("meta_seen") == json.dumps(sent, sort_keys=True), (
        f"GetTokensFromRefreshToken ClientMetadata reached the trigger as {via_get.get('meta_seen')!r}"
    )
    assert via_get["sub"] == base["sub"], "refreshed token names a different user than the sign-in"

    other = {"refresh-marker": marker, "channel": "initiate-auth"}
    reissued = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": refresh}, ClientMetadata=other,
    )["AuthenticationResult"]
    via_initiate = _claims(reissued["IdToken"])
    assert via_initiate.get("source_seen") == "TokenGeneration_RefreshTokens", (
        f"REFRESH_TOKEN_AUTH token carried trigger source {via_initiate.get('source_seen')!r}"
    )
    assert via_initiate.get("meta_seen") == "{}", (
        f"AdminInitiateAuth ClientMetadata reached the trigger as {via_initiate.get('meta_seen')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
