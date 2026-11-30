"""pre-token-trigger-request-preferred-role-follows-the-lowest-precedence-group."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-request-preferred-role-follows-the-lowest-precedence-group"
GROUP = "pre-token-generation"
SERVICES = ["cognito-idp"]

_SECRET = "Prec3dence-Echo-Pw!"
_TAG = {"sim2real": CHECK}

# The trigger reports the groupConfiguration it was handed inside a string claim and keeps the
# group claims as they are by returning that same object as groupOverrideDetails.
_TRIGGER = r'''
import json

def handler(event, context):
    seen = event["request"].get("groupConfiguration")
    event["response"] = {"claimsOverrideDetails": {
        "claimsToAddOrOverride": {"seen_group_config": json.dumps(seen)},
        "groupOverrideDetails": seen,
    }}
    return event
'''


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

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
    """Delete ``name`` until consecutive reads find it absent; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _role(ctx, iam, trust: dict) -> str:
    name = ctx.unique_name("sim2real-behav-ptpr-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _identity_pool_trust(ctx) -> dict:
    """A trust a group role carries; the role is only ever a claim value here."""
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": "cognito-identity.amazonaws.com"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {
            "cognito-identity.amazonaws.com:aud":
                f"{ctx.region}:00000000-0000-0000-0000-000000000000",
        }},
    }]}


def _function(ctx, lam, logs, role_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-behav-ptpr-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _TRIGGER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": buf.getvalue()}, Timeout=5,
                Tags=dict(_TAG),
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _seen_config(idp, pool_id: str, client_id: str, username: str) -> tuple[dict, dict]:
    """Sign in afresh; return (ID token claims, the groupConfiguration the trigger received)."""
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    body = result["IdToken"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert "seen_group_config" in claims, (
        f"the trigger's added claim is missing, so it did not run: claims {sorted(claims)!r}"
    )
    return claims, json.loads(claims["seen_group_config"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pre token generation trigger receives preferredRole as the role of the user's group with
    the lowest Precedence, beside every group and role; swapping Precedence swaps preferredRole.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    idp = ctx.client("cognito-idp")

    first_role = _role(ctx, iam, _identity_pool_trust(ctx))
    second_role = _role(ctx, iam, _identity_pool_trust(ctx))
    exec_role = _role(ctx, iam, {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]})
    fn_name, fn_arn = _function(ctx, lam, logs, exec_role)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-ptpr-pool-"),
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaArn": fn_arn, "LambdaVersion": "V1_0"}},
        UserPoolTags=dict(_TAG),
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="precedence-echo",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("sim2real-behav-ptpr-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    low, high = "ops-low", "ops-high"
    for group, precedence, role in ((low, 1, first_role), (high, 7, second_role)):
        idp.create_group(UserPoolId=pool_id, GroupName=group, Precedence=precedence,
                         RoleArn=role)
        ctx.on_cleanup(_teardown(
            lambda g=group: idp.delete_group(UserPoolId=pool_id, GroupName=g),
            "ResourceNotFoundException",
        ))
        idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)

    claims, seen = _seen_config(idp, pool_id, client_id, username)
    assert seen.get("preferredRole") == first_role, (
        f"with {low} at Precedence 1 and {high} at 7, the trigger must receive preferredRole "
        f"equal to {low}'s role; got {seen.get('preferredRole')!r}"
    )
    assert sorted(seen.get("groupsToOverride") or []) == sorted([low, high]), (
        f"groupsToOverride must name both groups, got {seen.get('groupsToOverride')!r}"
    )
    assert sorted(seen.get("iamRolesToOverride") or []) == sorted([first_role, second_role]), (
        f"iamRolesToOverride must hold both group roles, got {seen.get('iamRolesToOverride')!r}"
    )
    assert claims.get("cognito:preferred_role") == first_role, (
        f"returning the received configuration must keep cognito:preferred_role at {low}'s "
        f"role, got {claims.get('cognito:preferred_role')!r}"
    )

    # Swap the two Precedence values; re-send RoleArn so UpdateGroup cannot clear it.
    idp.update_group(UserPoolId=pool_id, GroupName=low, Precedence=7, RoleArn=first_role)
    idp.update_group(UserPoolId=pool_id, GroupName=high, Precedence=1, RoleArn=second_role)
    deadline = time.monotonic() + 90.0
    while True:
        claims, seen = _seen_config(idp, pool_id, client_id, username)
        if seen.get("preferredRole") == second_role:
            break
        assert seen.get("preferredRole") == first_role, (
            f"preferredRole must name one of the user's group roles while the swap propagates, "
            f"got {seen.get('preferredRole')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {high} moved to Precedence 1 the trigger kept receiving {low}'s role as "
                f"preferredRole for 90s"
            )
        time.sleep(2.0)
    assert claims.get("cognito:preferred_role") == second_role, (
        f"cognito:preferred_role must follow the swapped Precedence to {high}'s role, got "
        f"{claims.get('cognito:preferred_role')!r}"
    )
    assert sorted(seen.get("iamRolesToOverride") or []) == sorted([first_role, second_role]), (
        f"the swap must not change the role set, got {seen.get('iamRolesToOverride')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
