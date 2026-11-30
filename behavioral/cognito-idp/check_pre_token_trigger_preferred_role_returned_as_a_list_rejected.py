"""pre-token-trigger-preferred-role-returned-as-a-list-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-preferred-role-returned-as-a-list-rejected"
GROUP = "pre-token-generation"
SERVICES = ["cognito-idp"]

_SECRET = "Pref-As-L1st-Pw!"
_TAG = {"sim2real": CHECK}

# given_name picks whether preferredRole is returned in its documented form or malformed.
_TRIGGER = r'''
def handler(event, context):
    role = event["request"]["groupConfiguration"]["preferredRole"]
    malformed = event["request"]["userAttributes"].get("given_name") == "malformed"
    override = {"groupsToOverride": ["crew"], "iamRolesToOverride": [role], "preferredRole": role}
    override["preferredRole"] = [role] if malformed else role
    event["response"] = {"claimsOverrideDetails": {"groupOverrideDetails": override}}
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
    name = ctx.unique_name("sim2real-behav-ptpl-")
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
    name = ctx.unique_name("sim2real-behav-ptpl-fn-")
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


def _pool(ctx, idp, iam, lam, logs) -> tuple[str, str]:
    """A user pool whose V1_0 pre token generation trigger runs _TRIGGER; (pool id, client id)."""
    exec_role = _role(ctx, iam, {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]})
    fn_name, fn_arn = _function(ctx, lam, logs, exec_role)
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-ptpl-pool-"),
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
        UserPoolId=pool_id, ClientName="preferred-role-list",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    return pool_id, client_id


def _member(ctx, idp, pool_id: str, mode: str, groups: list[str]) -> str:
    """A confirmed user whose given_name selects the trigger's answer, in each of ``groups``."""
    username = ctx.unique_name("sim2real-behav-ptpl-u-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": mode}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    for group in groups:
        idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)
    return username


def _group(ctx, idp, pool_id: str, name: str, precedence: int, role_arn: str) -> None:
    idp.create_group(UserPoolId=pool_id, GroupName=name, Precedence=precedence, RoleArn=role_arn)
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_group(UserPoolId=pool_id, GroupName=name),
        "ResourceNotFoundException",
    ))


def _payload(token: str) -> dict:
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> tuple[dict, dict]:
    """Authenticate afresh; return the (ID token, access token) claims."""
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    return _payload(result["IdToken"]), _payload(result["AccessToken"])


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the sign-in to be refused, but it returned {sorted(result)!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A trigger answer whose groupOverrideDetails.preferredRole is a list, not a string, refuses
    the sign-in with InvalidLambdaResponseException; the same answer with a string issues tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    idp = ctx.client("cognito-idp")

    crew_role = _role(ctx, iam, _identity_pool_trust(ctx))
    pool_id, client_id = _pool(ctx, idp, iam, lam, logs)
    _group(ctx, idp, pool_id, "crew", 4, crew_role)
    control = _member(ctx, idp, pool_id, "wellformed", ["crew"])
    broken = _member(ctx, idp, pool_id, "malformed", ["crew"])

    id_control, _ = _sign_in(idp, pool_id, client_id, control)
    assert id_control.get("cognito:preferred_role") == crew_role, (
        f"with preferredRole in its documented form the token's cognito:preferred_role must be {crew_role!r}, got "
        f"{id_control.get('cognito:preferred_role')!r}"
    )

    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, broken))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"a malformed preferredRole must refuse the sign-in with InvalidLambdaResponseException "
        f"'Unrecognizable lambda output', got {got!r}"
    )
    user = idp.admin_get_user(UserPoolId=pool_id, Username=broken)
    assert (user["UserStatus"], user["Enabled"]) == ("CONFIRMED", True), (
        f"the refused sign-in must leave the user confirmed and enabled, got "
        f"{(user['UserStatus'], user['Enabled'])!r}"
    )

    # Restore: the same user, now answered in the documented form, signs in.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=broken,
        UserAttributes=[{"Name": "given_name", "Value": "wellformed"}],
    )
    deadline = time.monotonic() + 60.0
    while True:
        try:
            id_restored, _ = _sign_in(idp, pool_id, client_id, broken)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The attribute change reaches the trigger's event once it is visible to sign-in.
            if err["Code"] != "InvalidLambdaResponseException" or time.monotonic() > deadline:
                raise
            time.sleep(2.0)
    assert id_restored.get("cognito:preferred_role") == crew_role, (
        f"after the restore the token's cognito:preferred_role must be {crew_role!r}, got "
        f"{id_restored.get('cognito:preferred_role')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
