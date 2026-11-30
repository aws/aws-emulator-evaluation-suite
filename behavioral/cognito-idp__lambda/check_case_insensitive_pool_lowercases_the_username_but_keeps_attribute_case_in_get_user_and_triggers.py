"""case-insensitive-pool-lowercases-the-username-but-keeps-attribute-case-in-get-user-and-triggers."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-insensitive-pool-lowercases-the-username-but-keeps-attribute-case-in-get-user-and-triggers"
GROUP = "case-sensitivity"
SERVICES = ["cognito-idp", "lambda"]

# Pre token generation (v1) handler: echoes the user name and attributes it was handed as claims.
_HANDLER = '''
def handler(event, context):
    attrs = (event.get("request") or {}).get("userAttributes") or {}
    event["response"] = {
        "claimsOverrideDetails": {
            "claimsToAddOrOverride": {
                "name_seen": event.get("userName", ""),
                "email_seen": attrs.get("email", ""),
                "given_seen": attrs.get("given_name", ""),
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
    """A case-insensitive user pool returns a mixed-case username lowercase from GetUser and in the
    trigger event but keeps attribute case; a case-sensitive twin returns the username as written.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-cin-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-cin-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    username = "Mixed-Case-Member"
    email = "Mixed.Case.Member@Example.com"
    given = "MiXeD"
    password = "Vb2&" + ctx.unique_name("p-") + "-Qr"
    seen = {}
    for label, sensitive in (("insensitive", False), ("sensitive", True)):
        pool = idp.create_user_pool(
            PoolName=ctx.unique_name(f"sim2real-xsvc-cin-{label}-"),
            UsernameConfiguration={"CaseSensitive": sensitive},
            LambdaConfig={"PreTokenGeneration": fn_arn},
            UserPoolTags={"sim2real": CHECK},
        )["UserPool"]
        pool_id = pool["Id"]
        ctx.on_cleanup(_guarded(lambda pid=pool_id: idp.delete_user_pool(UserPoolId=pid),
                                "ResourceNotFoundException"))
        lam.add_permission(FunctionName=fn, StatementId=f"cognito-{label}",
                           Action="lambda:InvokeFunction",
                           Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"])
        client_id = idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=f"sim2real-cin-{label}",
            ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        )["UserPoolClient"]["ClientId"]
        idp.admin_create_user(
            UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "email", "Value": email}, {"Name": "given_name", "Value": given}],
        )
        idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                    Permanent=True)
        tokens = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]
        claims = _claims(tokens["IdToken"])
        me = idp.get_user(AccessToken=tokens["AccessToken"])
        attrs = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
        seen[label] = {
            "trigger": (claims.get("name_seen"), claims.get("email_seen"), claims.get("given_seen")),
            "get_user": (me["Username"], attrs.get("email"), attrs.get("given_name")),
        }

    flat = (username.lower(), email, given)
    kept = (username, email, given)
    assert seen["insensitive"] == {"trigger": flat, "get_user": flat}, (
        f"case-insensitive pool returned {seen['insensitive']!r}"
    )
    assert seen["sensitive"] == {"trigger": kept, "get_user": kept}, (
        f"case-sensitive pool returned {seen['sensitive']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
