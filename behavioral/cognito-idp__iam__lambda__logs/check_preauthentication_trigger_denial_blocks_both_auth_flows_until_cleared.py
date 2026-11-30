"""preauthentication-trigger-denial-blocks-both-auth-flows-until-cleared."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "preauthentication-trigger-denial-blocks-both-auth-flows-until-cleared"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp", "iam", "lambda", "logs"]

_LAMBDA_TRUST_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_LAMBDA_BASIC_EXECUTION_POLICY_ARN = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
)

_DENY_MESSAGE = "sign-in is disabled while this account is under review"

_HANDLER_SOURCE = '''
import os


def handler(event, context):
    username = event.get("userName", "")
    if username == os.environ["DENY_USERNAME"]:
        print(f"PREAUTH_DECISION deny {username}")
        raise Exception(os.environ["DENY_MESSAGE"])
    print(f"PREAUTH_DECISION allow {username}")
    return event
'''

_ROLE_PROPAGATION_ERROR = (
    "InvalidParameterValueException",
    "The role defined for the function cannot be assumed by Lambda.",
)

_DENIAL = (
    "UserLambdaValidationException",
    f"PreAuthentication failed with error {_DENY_MESSAGE}.",
)


def _teardown(undo, *not_found: str):
    """``undo()`` for cleanup; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == code, (
            f"expected error code {code!r}, got {err['Code']!r} ({err.get('Message')!r})"
        )
        assert err.get("Message") == message, (
            f"expected message {message!r}, got {err.get('Message')!r}"
        )
        return
    raise AssertionError(f"expected refusal {code!r}, but the call succeeded: {result!r}")


def _jwt_claims(token: str) -> dict:
    """The decoded JSON claims of a JWT's payload segment; no signature check."""
    payload = token.split(".")[1]
    padded = payload + "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def _create_role(ctx, iam):
    """A Lambda execution role trusting lambda.amazonaws.com, with basic log permissions."""
    role_name = ctx.unique_name("sim2real-behav-role-")
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_LAMBDA_BASIC_EXECUTION_POLICY_ARN)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(
            RoleName=role_name, PolicyArn=_LAMBDA_BASIC_EXECUTION_POLICY_ARN
        ),
        "NoSuchEntity",
    ))
    return role["Role"]["Arn"]


def _create_trigger_function(ctx, lam, logs, role_arn: str, deny_username: str):
    """A Lambda that denies ``deny_username`` and allows every other caller, logging its decision."""
    fn_name = ctx.unique_name("sim2real-behav-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER_SOURCE)
    kwargs = dict(
        FunctionName=fn_name,
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": zip_buf.getvalue()},
        Timeout=15,
        MemorySize=128,
        Environment={"Variables": {"DENY_USERNAME": deny_username, "DENY_MESSAGE": _DENY_MESSAGE}},
    )
    deadline = time.monotonic() + 60.0
    while True:
        try:
            created = lam.create_function(**kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            pair = (err["Code"], err.get("Message"))
            if pair != _ROLE_PROPAGATION_ERROR or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"
    ))

    deadline = time.monotonic() + 60.0
    state = created.get("State")
    while state != "Active":
        if time.monotonic() > deadline:
            raise AssertionError(f"function {fn_name!r} never reached Active, last state {state!r}")
        time.sleep(2)
        state = lam.get_function_configuration(FunctionName=fn_name)["State"]
    return fn_name, created["FunctionArn"]


def _marker_lines(logs, group: str, start_ms: int, needle: str) -> list:
    """Every log line in ``group`` since ``start_ms`` containing ``needle``; none before it exists."""
    lines = []
    token = None
    while True:
        kwargs = {"logGroupName": group, "startTime": start_ms}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and not lines:
                return lines
            raise
        lines.extend(e["message"] for e in page["events"] if needle in e["message"])
        token = page.get("nextToken")
        if not token:
            return lines


def _wait_for_exact_count(fn, target: int, *, budget_s: float = 90.0, interval_s: float = 3.0) -> list:
    """Poll ``fn()`` (a list) until it holds ``target`` entries, never a weaker count."""
    deadline = time.monotonic() + budget_s
    lines = fn()
    while len(lines) < target:
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {target} matching log line(s), saw {len(lines)}: {lines!r}")
        time.sleep(interval_s)
        lines = fn()
    return lines


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A PreAuthentication trigger denying one user blocks InitiateAuth and AdminInitiateAuth for
    that user while it stays CONFIRMED and enabled; a second, allowed user signs in on both
    flows, and removing the trigger restores the first user's sign-in on both flows."""
    cognito = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    deny_username = ctx.unique_name("sim2real-behav-user-deny-")
    allow_username = ctx.unique_name("sim2real-behav-user-allow-")
    password = "CorrectHorse9!"

    role_arn = _create_role(ctx, iam)
    start_ms = int(time.time() * 1000)
    fn_name, fn_arn = _create_trigger_function(ctx, lam, logs, role_arn, deny_username)
    log_group = f"/aws/lambda/{fn_name}"

    pool_name = ctx.unique_name("sim2real-behav-pool-")
    pool = cognito.create_user_pool(PoolName=pool_name)
    pool_id = pool["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cognito.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    pool_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}"

    lam.add_permission(
        FunctionName=fn_name, StatementId="sim2real-cognito-preauth", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool_arn,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn_name, StatementId="sim2real-cognito-preauth"),
        "ResourceNotFoundException",
    ))

    client_name = ctx.unique_name("sim2real-behav-client-")
    client = cognito.create_user_pool_client(
        UserPoolId=pool_id, ClientName=client_name, GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH"],
    )
    client_id = client["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: cognito.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    for username in (deny_username, allow_username):
        cognito.admin_create_user(
            UserPoolId=pool_id, Username=username, TemporaryPassword=password,
            MessageAction="SUPPRESS",
        )
        ctx.on_cleanup(_teardown(
            lambda u=username: cognito.admin_delete_user(UserPoolId=pool_id, Username=u),
            "UserNotFoundException",
        ))
        cognito.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=password, Permanent=True
        )

    cognito.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreAuthentication": fn_arn})

    expect_error(
        lambda: cognito.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": deny_username, "PASSWORD": password},
        ),
        *_DENIAL,
    )
    expect_error(
        lambda: cognito.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": deny_username, "PASSWORD": password},
        ),
        *_DENIAL,
    )

    deny_lines = _wait_for_exact_count(
        lambda: _marker_lines(logs, log_group, start_ms, f"deny {deny_username}"), 2,
    )
    assert len(deny_lines) == 2, f"expected exactly 2 deny invocations, saw {deny_lines!r}"

    denied_user = cognito.admin_get_user(UserPoolId=pool_id, Username=deny_username)
    assert denied_user["UserStatus"] == "CONFIRMED", (
        f"expected {deny_username!r} to stay CONFIRMED, got {denied_user['UserStatus']!r}"
    )
    assert denied_user["Enabled"] is True, f"expected {deny_username!r} to stay enabled, got disabled"

    init_allowed = cognito.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": allow_username, "PASSWORD": password},
    )
    admin_allowed = cognito.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": allow_username, "PASSWORD": password},
    )
    for label, result in (("InitiateAuth", init_allowed), ("AdminInitiateAuth", admin_allowed)):
        auth = result["AuthenticationResult"]
        assert auth["TokenType"] == "Bearer", f"{label}: expected Bearer, got {auth['TokenType']!r}"
        claims = _jwt_claims(auth["IdToken"])
        assert claims["token_use"] == "id", f"{label}: expected an id token, got {claims['token_use']!r}"
        assert claims["cognito:username"] == allow_username, (
            f"{label}: id token names {claims['cognito:username']!r}, expected {allow_username!r}"
        )
        assert claims["aud"] == client_id, f"{label}: id token aud {claims['aud']!r} != {client_id!r}"

    allow_lines = _wait_for_exact_count(
        lambda: _marker_lines(logs, log_group, start_ms, f"allow {allow_username}"), 2,
    )
    assert len(allow_lines) == 2, f"expected exactly 2 allow invocations, saw {allow_lines!r}"

    cognito.update_user_pool(UserPoolId=pool_id, LambdaConfig={})

    clear_start_ms = int(time.time() * 1000)
    restored_init = cognito.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": deny_username, "PASSWORD": password},
    )
    restored_admin = cognito.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": deny_username, "PASSWORD": password},
    )
    for label, result in (("InitiateAuth", restored_init), ("AdminInitiateAuth", restored_admin)):
        auth = result["AuthenticationResult"]
        assert auth["TokenType"] == "Bearer", f"{label}: expected Bearer, got {auth['TokenType']!r}"
        claims = _jwt_claims(auth["IdToken"])
        assert claims["cognito:username"] == deny_username, (
            f"{label}: id token names {claims['cognito:username']!r}, expected {deny_username!r}"
        )

    # Positive control ordered after the restored sign-ins: once its line is delivered, any
    # trigger invocation for the restored user would have been delivered too.
    control_marker = ctx.unique_name("sim2real-behav-ctrl-")
    lam.invoke(FunctionName=fn_name, Payload=json.dumps({"userName": control_marker}).encode())
    _wait_for_exact_count(
        lambda: _marker_lines(logs, log_group, clear_start_ms, f"allow {control_marker}"), 1,
    )
    stray = _marker_lines(logs, log_group, clear_start_ms, deny_username)
    assert stray == [], (
        f"the trigger was cleared, but the lambda still logged for {deny_username!r}: {stray!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
