"""pre-token-trigger-group-override-replaces-the-whole-group-configuration."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-group-override-replaces-the-whole-group-configuration"
GROUP = "pre-token-generation"
SERVICES = ["cognito-idp"]

_SECRET = "Wh0le-Replace-Pw!"
_TAG = {"sim2real": CHECK}

# given_name picks the groupOverrideDetails the trigger returns; family_name carries the role
# ARNs it may name, as a JSON list.
_TRIGGER = r'''
import json

def handler(event, context):
    mode = event["request"]["userAttributes"].get("given_name")
    roles = json.loads(event["request"]["userAttributes"]["family_name"])
    if mode == "preferred-only":
        override = {"preferredRole": roles[1]}
    else:
        override = {"groupsToOverride": ["auditors"], "iamRolesToOverride": [roles[0]],
                    "preferredRole": roles[1]}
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
    name = ctx.unique_name("sim2real-behav-ptwr-")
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
    name = ctx.unique_name("sim2real-behav-ptwr-fn-")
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
        PoolName=ctx.unique_name("sim2real-behav-ptwr-pool-"),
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
        UserPoolId=pool_id, ClientName="whole-replacement",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    return pool_id, client_id


def _member(ctx, idp, pool_id: str, mode: str, groups: list[str]) -> str:
    """A confirmed user whose given_name selects the trigger's answer, in each of ``groups``."""
    username = ctx.unique_name("sim2real-behav-ptwr-u-")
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """groupOverrideDetails replaces the whole group configuration: fields it omits vanish from the
    tokens, the values it names are taken as given, and the user's real memberships are unchanged.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    idp = ctx.client("cognito-idp")

    member_role = _role(ctx, iam, _identity_pool_trust(ctx))
    listed_role = _role(ctx, iam, _identity_pool_trust(ctx))
    chosen_role = _role(ctx, iam, _identity_pool_trust(ctx))
    pool_id, client_id = _pool(ctx, idp, iam, lam, logs)
    _group(ctx, idp, pool_id, "editors", 2, member_role)

    roles_attr = {"Name": "family_name", "Value": json.dumps([listed_role, chosen_role])}
    full = _member(ctx, idp, pool_id, "full", ["editors"])
    partial = _member(ctx, idp, pool_id, "preferred-only", ["editors"])
    for username in (full, partial):
        idp.admin_update_user_attributes(
            UserPoolId=pool_id, Username=username, UserAttributes=[roles_attr]
        )

    id_full, access_full = _sign_in(idp, pool_id, client_id, full)
    assert id_full.get("cognito:groups") == ["auditors"], (
        f"cognito:groups in the ID token must be exactly the override ['auditors'], got "
        f"{id_full.get('cognito:groups')!r}"
    )
    assert access_full.get("cognito:groups") == ["auditors"], (
        f"cognito:groups in the access token must be exactly the override ['auditors'], got "
        f"{access_full.get('cognito:groups')!r}"
    )
    assert id_full.get("cognito:roles") == [listed_role], (
        f"cognito:roles must be exactly iamRolesToOverride, one role; got "
        f"{len(id_full.get('cognito:roles') or [])} value(s), matching: "
        f"{id_full.get('cognito:roles') == [listed_role]}"
    )
    # preferredRole is copied as given, even when iamRolesToOverride does not list it.
    assert id_full.get("cognito:preferred_role") == chosen_role, (
        f"cognito:preferred_role must be the returned preferredRole, got "
        f"{id_full.get('cognito:preferred_role')!r}"
    )

    id_partial, access_partial = _sign_in(idp, pool_id, client_id, partial)
    assert id_partial.get("cognito:preferred_role") == chosen_role, (
        f"a preferredRole-only override must still set cognito:preferred_role, got "
        f"{id_partial.get('cognito:preferred_role')!r}"
    )
    for claim in ("cognito:groups", "cognito:roles"):
        assert claim not in id_partial, (
            f"an override naming only preferredRole replaces the whole configuration, so {claim} "
            f"must be absent from the ID token; it holds {id_partial.get(claim)!r}"
        )
    assert "cognito:groups" not in access_partial, (
        f"an override with no groupsToOverride must leave the access token without "
        f"cognito:groups; it holds {access_partial.get('cognito:groups')!r}"
    )

    # The override shapes the tokens only: both users are still in the one real group.
    for username in (full, partial):
        names = [g["GroupName"] for g in idp.admin_list_groups_for_user(
            UserPoolId=pool_id, Username=username)["Groups"]]
        assert names == ["editors"], (
            f"AdminListGroupsForUser must still report the real membership ['editors'], got "
            f"{names!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
