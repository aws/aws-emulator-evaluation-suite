"""pre-token-trigger-sees-group-roles-and-replaces-the-id-token-role-claims."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-sees-group-roles-and-replaces-the-id-token-role-claims"
GROUP = "token-customization"
SERVICES = ["cognito-idp", "lambda"]

_TAG = "pre-token-group-roles"

# Echo the incoming role configuration as claims, then keep only the roles that were not
# preferred and make the first of them the preferred one.
_HANDLER = '''
import json


def handler(event, context):
    cfg = event["request"]["groupConfiguration"]
    roles = cfg.get("iamRolesToOverride") or []
    preferred = cfg.get("preferredRole")
    kept = sorted(r for r in roles if r != preferred)
    event["response"]["claimsOverrideDetails"] = {
        "claimsToAddOrOverride": {
            "seen_roles": json.dumps(sorted(roles)),
            "seen_preferred": json.dumps(preferred),
            "seen_groups": json.dumps(sorted(cfg.get("groupsToOverride") or [])),
        },
        "groupOverrideDetails": {
            "groupsToOverride": cfg.get("groupsToOverride") or [],
            "iamRolesToOverride": kept,
            "preferredRole": kept[0] if kept else "",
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


def _make_role(iam, name: str, trust: dict) -> str:
    return iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """The pre token generation event lists every IAM role of the user's groups and the role of the
    highest-precedence group, and iamRolesToOverride and preferredRole replace the role claims.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    # The group roles are never assumed here; they trust only this account and carry no policy.
    account_trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    lead_role_name = ctx.unique_name("sim2real-ptgr-lead-")
    lead_role = _make_role(iam, lead_role_name, account_trust)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=lead_role_name), "NoSuchEntity"))
    crew_role_name = ctx.unique_name("sim2real-ptgr-crew-")
    crew_role = _make_role(iam, crew_role_name, account_trust)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=crew_role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-ptgr-fn-")
    exec_role_name = ctx.unique_name("sim2real-ptgr-exec-")
    lambda_trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    exec_role = _make_role(iam, exec_role_name, lambda_trust)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role_name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))

    fn_arn = _create_function(lam, fn_name, exec_role)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ptgr-pool-"), UserPoolTags={"sim2real": _TAG},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="ptgr-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    # A lower Precedence number wins, so the lead group's role is the preferred one.
    cog.create_group(UserPoolId=pool_id, GroupName="shift-leads", RoleArn=lead_role, Precedence=1)
    cog.create_group(UserPoolId=pool_id, GroupName="floor-crew", RoleArn=crew_role, Precedence=7)

    username = "paulo.santos"
    password = "Vr4#" + ctx.unique_name("pw").replace("-", "")[-16:] + "qQ"
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    for group in ("shift-leads", "floor-crew"):
        cog.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)

    baseline = _payload(_sign_in(cog, pool_id, client_id, username, password)["IdToken"])
    assert sorted(baseline.get("cognito:roles") or []) == sorted([lead_role, crew_role]), (
        f"before the trigger, cognito:roles held {len(baseline.get('cognito:roles') or [])} "
        f"value(s), expected exactly the two group roles"
    )
    assert baseline.get("cognito:preferred_role") == lead_role, (
        "before the trigger, cognito:preferred_role was not the role of the Precedence 1 group: "
        f"{'absent' if 'cognito:preferred_role' not in baseline else 'another role'}"
    )

    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreTokenGeneration": fn_arn})

    claims = _payload(_sign_in(cog, pool_id, client_id, username, password)["IdToken"])
    seen_roles = json.loads(claims.get("seen_roles", "null"))
    assert seen_roles == sorted([lead_role, crew_role]), (
        f"the trigger's request listed {seen_roles if seen_roles is None else len(seen_roles)} "
        f"role(s) in iamRolesToOverride, expected exactly the two group roles"
    )
    seen_preferred = json.loads(claims.get("seen_preferred", "null"))
    assert seen_preferred == lead_role, (
        "the trigger's request preferredRole was not the Precedence 1 group's role, as a string: "
        f"got a {type(seen_preferred).__name__}"
    )
    seen_groups = json.loads(claims.get("seen_groups", "null"))
    assert seen_groups == ["floor-crew", "shift-leads"], (
        f"the trigger's request groupsToOverride was {seen_groups!r}"
    )
    assert claims.get("cognito:roles") == [crew_role], (
        f"after the override, cognito:roles held {len(claims.get('cognito:roles') or [])} "
        f"value(s), expected only the non-preferred group role"
    )
    assert claims.get("cognito:preferred_role") == crew_role, (
        "after the override, cognito:preferred_role is not the role the trigger chose"
    )
    assert sorted(claims.get("cognito:groups") or []) == ["floor-crew", "shift-leads"], (
        f"the trigger kept both groups, yet cognito:groups is {claims.get('cognito:groups')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
