"""admin-respond-to-auth-challenge-rejects-when-pre-token-trigger-raises."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'admin-respond-to-auth-challenge-rejects-when-pre-token-trigger-raises'
GROUP = 'triggers'
SERVICES = ['cognito-idp']

_TEMP_PASSWORD = "Example-Temp0rary!"
_NEW_PASSWORD = "Example-Rotated9!"
_REFUSAL_TEXT = "token issuance withheld for this account"

_HANDLER = f'''
def handler(event, context):
    if event["userName"].startswith("sim2real-block-"):
        raise Exception("{_REFUSAL_TEXT}")
    event["response"] = {{"claimsOverrideDetails": {{"claimsToAddOrOverride": {{
        "trigger_stamp": "issued-by-trigger"}}}}}}
    return event
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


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
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger function, retrying only while the new role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get(
                "Message", ""
            ) or attempt == 7 or _time_left(ctx) < 60:
                raise
            time.sleep(delay)  # IAM propagation of the role created above
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 60))
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r} instead of Active"
        assert time.monotonic() < deadline, "function did not become Active in time"
        time.sleep(1)


def _claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _new_password_session(idp, pool_id: str, client_id: str, username: str) -> str:
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _TEMP_PASSWORD},
    )
    assert out.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"first sign-in with a temporary password gave {out.get('ChallengeName')!r}"
    )
    return out["Session"]


def _answer(idp, pool_id: str, client_id: str, username: str, session: str) -> dict:
    return idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=session,
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": _NEW_PASSWORD},
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pre token generation trigger that raises turns the challenge answer into
    UserLambdaValidationException carrying its error, while a twin user it admits gets tokens
    bearing the trigger's claim.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-behav-pretoken-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-behav-pretoken-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(ctx, lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn_name)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pretoken-pool-"),
        LambdaConfig={"PreTokenGeneration": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-pretoken-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    admitted = ctx.unique_name("sim2real-allow-")
    blocked = ctx.unique_name("sim2real-block-")
    for user in (admitted, blocked):
        idp.admin_create_user(UserPoolId=pool_id, Username=user,
                              TemporaryPassword=_TEMP_PASSWORD, MessageAction="SUPPRESS")

    # Positive control: the admitted twin completes the same challenge and the trigger's claim
    # lands in its ID token.
    ok = _answer(idp, pool_id, client_id, admitted,
                 _new_password_session(idp, pool_id, client_id, admitted))
    result = ok.get("AuthenticationResult")
    assert result and result.get("IdToken"), f"admitted user got no tokens: {sorted(ok)!r}"
    stamp = _claims(result["IdToken"]).get("trigger_stamp")
    assert stamp == "issued-by-trigger", f"ID token claim from the trigger was {stamp!r}"

    session = _new_password_session(idp, pool_id, client_id, blocked)
    got = _refusal(lambda: _answer(idp, pool_id, client_id, blocked, session))
    assert got == ("UserLambdaValidationException",
                   f"PreTokenGeneration failed with error {_REFUSAL_TEXT}."), (
        f"answering the challenge while the trigger raised gave {got!r}"
    )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=blocked)["UserStatus"]
    # The new password is stored before tokens are generated, so only issuance is withheld.
    assert status == "CONFIRMED", (
        f"after the refused answer the blocked user's status was {status!r}"
    )
    again = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": blocked, "PASSWORD": _NEW_PASSWORD},
    ))
    assert again == ("UserLambdaValidationException",
                     f"PreTokenGeneration failed with error {_REFUSAL_TEXT}."), (
        f"signing in with the stored new password while the trigger raises gave {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
