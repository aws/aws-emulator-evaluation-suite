"""pre-token-trigger-empty-group-override-suppresses-group-claims-and-null-keeps-them."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-empty-group-override-suppresses-group-claims-and-null-keeps-them"
GROUP = "pre-token-generation"
SERVICES = ["cognito-idp"]

_SECRET = "Empty-Or-Nu11-Pw!"
_TAG = {"sim2real": CHECK}

# given_name picks whether groupOverrideDetails is an empty object or JSON null.
_TRIGGER = r'''
def handler(event, context):
    empty = event["request"]["userAttributes"].get("given_name") == "empty"
    event["response"] = {"claimsOverrideDetails": {
        "claimsToAddOrOverride": {"override_kind": "empty" if empty else "null"},
        "groupOverrideDetails": {} if empty else None,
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
    name = ctx.unique_name("sim2real-behav-pten-")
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
    name = ctx.unique_name("sim2real-behav-pten-fn-")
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
        PoolName=ctx.unique_name("sim2real-behav-pten-pool-"),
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
        UserPoolId=pool_id, ClientName="empty-or-null",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    return pool_id, client_id


def _member(ctx, idp, pool_id: str, mode: str, groups: list[str]) -> str:
    """A confirmed user whose given_name selects the trigger's answer, in each of ``groups``."""
    username = ctx.unique_name("sim2real-behav-pten-u-")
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
    """An empty groupOverrideDetails object suppresses cognito:groups, cognito:roles and
    cognito:preferred_role, while a null groupOverrideDetails keeps the user's groups.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    idp = ctx.client("cognito-idp")

    lead_role = _role(ctx, iam, _identity_pool_trust(ctx))
    pool_id, client_id = _pool(ctx, idp, iam, lam, logs)
    _group(ctx, idp, pool_id, "leads", 3, lead_role)
    kept = _member(ctx, idp, pool_id, "null", ["leads"])
    emptied = _member(ctx, idp, pool_id, "empty", ["leads"])

    # The twin: same group, same trigger; only the returned override differs.
    id_kept, access_kept = _sign_in(idp, pool_id, client_id, kept)
    assert id_kept.get("override_kind") == "null", (
        f"the trigger's marker claim must read 'null', got {id_kept.get('override_kind')!r}"
    )
    assert id_kept.get("cognito:groups") == ["leads"], (
        f"a null groupOverrideDetails must keep cognito:groups ['leads'], got "
        f"{id_kept.get('cognito:groups')!r}"
    )
    assert access_kept.get("cognito:groups") == ["leads"], (
        f"a null groupOverrideDetails must keep the access token's cognito:groups ['leads'], got "
        f"{access_kept.get('cognito:groups')!r}"
    )
    assert id_kept.get("cognito:preferred_role") == lead_role, (
        f"a null groupOverrideDetails must keep the group's role as cognito:preferred_role, "
        f"got {id_kept.get('cognito:preferred_role')!r}"
    )
    assert id_kept.get("cognito:roles") == [lead_role], (
        f"a null groupOverrideDetails must keep cognito:roles as the group's one role, got "
        f"{len(id_kept.get('cognito:roles') or [])} value(s)"
    )

    id_empty, access_empty = _sign_in(idp, pool_id, client_id, emptied)
    assert id_empty.get("override_kind") == "empty", (
        f"the trigger's marker claim must read 'empty', got {id_empty.get('override_kind')!r}"
    )
    for claim in ("cognito:groups", "cognito:roles", "cognito:preferred_role"):
        assert claim not in id_empty, (
            f"an empty groupOverrideDetails must suppress {claim} in the ID token; it holds "
            f"{id_empty.get(claim)!r}"
        )
    assert "cognito:groups" not in access_empty, (
        f"an empty groupOverrideDetails must suppress cognito:groups in the access token; it "
        f"holds {access_empty.get('cognito:groups')!r}"
    )
    names = [g["GroupName"] for g in idp.admin_list_groups_for_user(
        UserPoolId=pool_id, Username=emptied)["Groups"]]
    assert names == ["leads"], (
        f"suppressing the claims must not remove the membership; AdminListGroupsForUser "
        f"reports {names!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
