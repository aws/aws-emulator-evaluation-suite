"""post-authentication-error-rejects-new-password-challenge-response."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-authentication-error-rejects-new-password-challenge-response"
GROUP = "triggers"
SERVICES = ["cognito-idp"]

_REASON = "account review pending"

# The handler raises only when the caller's client metadata asks it to.
_HANDLER = f"""
def handler(event, context):
    meta = (event.get("request") or {{}}).get("clientMetadata") or {{}}
    if meta.get("verdict") == "refuse":
        raise Exception({_REASON!r})
    return event
"""

_TEMP = "Tmp-Start-9q2Lx!"
_FINAL = "Kept-Final-4wZr7!"
_LAMBDA_CODES = ("UserLambdaValidationException", "UnexpectedLambdaException",
                 "AccessDeniedException")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(out)!r}")


def _teardown(undo, *gone):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise
    return run_undo


def _reap_log_group(logs, name, budget_s=60.0):
    """Delete the function's log group until three reads in a row find none."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _challenge(cog, client_id, username):
    """Sign in with the temporary password; return the NEW_PASSWORD_REQUIRED session."""
    out = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _TEMP},
    )
    assert out.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary-password sign-in answered challenge {out.get('ChallengeName')!r}"
    )
    return out["Session"]


def _answer(cog, client_id, username, session, verdict):
    return cog.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session,
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": _FINAL},
        ClientMetadata={"verdict": verdict},
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PostAuthentication trigger that raises makes RespondToAuthChallenge fail with
    UserLambdaValidationException naming the trigger and its error text, and issues no tokens,
    while a twin user's identical answer with a passing trigger gets tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-post-authentication.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-postauth-")
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    role_name = ctx.unique_name("sim2real-postauth-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_HANDLER)}, Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 + attempt)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 120))
    while lam.get_function_configuration(FunctionName=fn_name)["State"] != "Active":
        assert time.monotonic() < deadline, "the trigger function never became Active"
        time.sleep(2)

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-postauth-pool-"),
        LambdaConfig={"PostAuthentication": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: cog.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-post-authentication",
        Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-postauth-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    names = {}
    for role in ("warm", "twin", "held"):
        names[role] = ctx.unique_name(f"sim2real-{role}-")
        cog.admin_create_user(UserPoolId=pool_id, Username=names[role],
                              TemporaryPassword=_TEMP, MessageAction="SUPPRESS")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=names["warm"], Password=_FINAL,
                                Permanent=True)

    # The wiring works: a confirmed user signs in through the trigger once the grant applies.
    for attempt in range(10):
        try:
            warm = cog.initiate_auth(
                ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                AuthParameters={"USERNAME": names["warm"], "PASSWORD": _FINAL},
                ClientMetadata={"verdict": "allow"},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _LAMBDA_CODES or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    assert "IdToken" in warm.get("AuthenticationResult", {}), (
        f"the confirmed user's sign-in returned no tokens: {sorted(warm)!r}"
    )

    # Positive control: the twin's identical answer with a passing trigger gets tokens.
    twin = _answer(cog, client_id, names["twin"], _challenge(cog, client_id, names["twin"]),
                   "allow")
    assert "IdToken" in twin.get("AuthenticationResult", {}), (
        f"the twin's challenge answer returned no tokens: {sorted(twin)!r}"
    )

    session = _challenge(cog, client_id, names["held"])
    got = _refusal(lambda: _answer(cog, client_id, names["held"], session, "refuse"))
    assert got == ("UserLambdaValidationException",
                   f"PostAuthentication failed with error {_REASON}."), (
        f"a raising PostAuthentication trigger answered {got!r}"
    )

    status = cog.admin_get_user(UserPoolId=pool_id, Username=names["held"])["UserStatus"]
    twin_status = cog.admin_get_user(UserPoolId=pool_id, Username=names["twin"])["UserStatus"]
    assert twin_status == "CONFIRMED", f"the twin's status is {twin_status!r}, expected CONFIRMED"
    assert status == "CONFIRMED", (
        f"after the refused answer the held user's status is {status!r}, expected CONFIRMED"
    )

    # The password set in the refused answer is the one that signs the held user in.
    again = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": names["held"], "PASSWORD": _FINAL},
        ClientMetadata={"verdict": "allow"},
    )
    assert "IdToken" in again.get("AuthenticationResult", {}), (
        f"signing in with the new password returned no tokens: {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
