"""v1-group-override-replaces-groups-claim-in-both-tokens-without-changing-membership."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "v1-group-override-replaces-groups-claim-in-both-tokens-without-changing-membership"
GROUP = "trigger-event-version"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Sim2real-Signin-7!"
_HANDLER = (
    "def handler(event, context):\n"
    "    held = event['request']['groupConfiguration']['groupsToOverride']\n"
    "    event['response'] = {'claimsOverrideDetails': {\n"
    "        'claimsToAddOrOverride': {'groups_in_request': ','.join(sorted(held))},\n"
    "        'groupOverrideDetails': {'groupsToOverride': ['night-shift']},\n"
    "    }}\n"
    "    return event\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _payload(jwt: str) -> dict:
    """The claims segment of a compact JWT."""
    seg = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _function(ctx, iam, lam, name: str) -> str:
    """A trigger function on a role with no permissions; returns its ARN once Active."""
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=5, Tags={"sim2real": CHECK},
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
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    partition = arn.split(":")[1]
    lam.add_permission(
        FunctionName=name, StatementId="cognito-trigger", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:cognito-idp:{ctx.region}:{ctx.account}:userpool/*",
    )
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A V1_0 pre token generation event lists the user's real groups, and the reply's
    groupsToOverride replaces cognito:groups in both the ID and the access token while the user's
    group membership in the pool stays as it was.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp, lam, iam = ctx.client("cognito-idp"), ctx.client("lambda"), ctx.client("iam")
    fn_arn = _function(ctx, iam, lam, ctx.unique_name("sim2real-xsvc-ptgo-"))

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-pt-"), UserPoolTier="ESSENTIALS",
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaArn": fn_arn, "LambdaVersion": "V1_0"}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    client = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    for group in ("day-shift", "on-call"):
        idp.create_group(UserPoolId=pool, GroupName=group)
    idp.admin_create_user(UserPoolId=pool, Username="member", MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username="member", Password=_SECRET,
                                Permanent=True)
    for group in ("day-shift", "on-call"):
        idp.admin_add_user_to_group(UserPoolId=pool, Username="member", GroupName=group)

    tokens = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "member", "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    id_claims, access_claims = _payload(tokens["IdToken"]), _payload(tokens["AccessToken"])

    assert id_claims.get("groups_in_request") == "day-shift,on-call", (
        f"the V1_0 event listed groups {id_claims.get('groups_in_request')!r}, "
        "expected 'day-shift,on-call'"
    )
    assert id_claims.get("cognito:groups") == ["night-shift"], (
        f"ID token cognito:groups is {id_claims.get('cognito:groups')!r}, expected ['night-shift']"
    )
    assert access_claims.get("cognito:groups") == ["night-shift"], (
        f"access token cognito:groups is {access_claims.get('cognito:groups')!r}, "
        "expected ['night-shift']"
    )
    assert "groups_in_request" not in access_claims, (
        f"a V1_0 reply added a claim to the access token: {sorted(access_claims)!r}"
    )

    pages = idp.get_paginator("admin_list_groups_for_user").paginate(
        UserPoolId=pool, Username="member"
    )
    held = sorted(g["GroupName"] for page in pages for g in page["Groups"])
    assert held == ["day-shift", "on-call"], (
        f"after the override the user belongs to {held!r}, expected ['day-shift', 'on-call']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
