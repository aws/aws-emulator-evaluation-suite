"""get-client-token-on-a-pool-without-a-domain-runs-the-v3-pre-token-trigger."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-client-token-on-a-pool-without-a-domain-runs-the-v3-pre-token-trigger"
GROUP = "token-customization"
SERVICES = ["cognito-idp", "lambda"]

_STAMP_SOURCE = '''
def handler(event, context):
    request = event["request"]
    stamped = {
        "m2m_source": event["triggerSource"],
        "m2m_caller": event["callerContext"]["clientId"],
        "m2m_scopes": " ".join(sorted(request.get("scopes") or [])),
        "m2m_job": (request.get("clientMetadata") or {}).get("job", "none"),
    }
    event["response"]["claimsAndScopeOverrideDetails"] = {
        "accessTokenGeneration": {"claimsToAddOrOverride": stamped}
    }
    return event
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("stamp.py", source)
    return buf.getvalue()


def _runner_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic),
                             "NoSuchEntity"))
    return arn


def _stamp_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="stamp.handler",
                Code={"ZipFile": _archive(_STAMP_SOURCE)}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _claims(jwt: str) -> dict:
    """The payload of a compact JWT, decoded without verification."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"the access token has {len(parts)} dot-separated parts, not 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """GetClientToken issues an M2M access token on a pool with no domain, and its V3 pre token
    trigger sees the client, the granted scopes and ClientMetadata and adds claims to that token.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-define-resource-servers.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-stamp-")

    role_arn = _runner_role(ctx, iam, ctx.unique_name("sim2real-xsvc-stamp-role-"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _stamp_function(ctx, lam, fn_name, role_arn)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-stamp-pool-"),
        UserPoolTier="ESSENTIALS",
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaVersion": "V3_0", "LambdaArn": fn_arn}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="cognito-stamp",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)

    server = ctx.unique_name("sim2real-inventory-")
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=server, Name="inventory",
        Scopes=[{"ScopeName": "read", "ScopeDescription": "read stock"},
                {"ScopeName": "write", "ScopeDescription": "change stock"}],
    )
    granted = [f"{server}/read", f"{server}/write"]
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="stamp-machine", GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"], AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthScopes=granted,
    )["UserPoolClient"]
    client_id, secret = app["ClientId"], app["ClientSecret"]

    described = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert described.get("Domain") is None and described.get("CustomDomain") is None, (
        f"the pool reports a domain {described.get('Domain')!r} / {described.get('CustomDomain')!r}"
    )

    one = idp.get_client_token(ClientId=client_id, Secret=secret, Scopes=[f"{server}/read"],
                               ClientMetadata={"job": "nightly-restock"})["ClientAuthenticationResult"]
    assert one["TokenType"] == "Bearer", f"GetClientToken returned TokenType {one['TokenType']!r}"
    claims = _claims(one["AccessToken"])
    expected = {
        "token_use": "access", "client_id": client_id, "scope": f"{server}/read",
        "m2m_source": "TokenGeneration_ClientCredentials", "m2m_caller": client_id,
        "m2m_scopes": f"{server}/read", "m2m_job": "nightly-restock",
    }
    seen = {k: claims.get(k) for k in expected}
    assert seen == expected, f"the scoped token carries {seen!r}, expected {expected!r}"
    assert "sub" in claims and claims["iss"].endswith(f"/{pool_id}"), (
        f"the token's iss {claims.get('iss')!r} does not name the pool"
    )

    # No Scopes requested: every scope the client allows is granted, and the trigger sees them all.
    every = idp.get_client_token(ClientId=client_id, Secret=secret)["ClientAuthenticationResult"]
    claims = _claims(every["AccessToken"])
    assert set(claims["scope"].split()) == set(granted), (
        f"a token without requested scopes holds {claims['scope']!r}, expected {sorted(granted)!r}"
    )
    seen = (claims.get("m2m_scopes"), claims.get("m2m_job"))
    assert seen == (" ".join(sorted(granted)), "none"), (
        f"the trigger saw scopes and job {seen!r} for the unscoped request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
