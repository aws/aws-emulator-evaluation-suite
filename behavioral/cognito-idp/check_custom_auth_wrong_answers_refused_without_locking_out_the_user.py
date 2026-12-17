"""custom-auth-wrong-answers-refused-without-locking-out-the-user."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-auth-wrong-answers-refused-without-locking-out-the-user"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_PASSWORD = "Copper-Fjord-64#lantern"
_INCORRECT = ("NotAuthorizedException", "Incorrect username or password.")
_LOCKED = ("NotAuthorizedException", "Password attempts exceeded")
_LOCKOUT_BUDGET_S = 120.0

_TRIGGER = '''
import secrets


def handler(event, context):
    source = event["triggerSource"]
    request, response = event["request"], event["response"]
    if source == "DefineAuthChallenge_Authentication":
        rounds = request.get("session") or []
        if not rounds:
            response.update(challengeName="CUSTOM_CHALLENGE", issueTokens=False,
                            failAuthentication=False)
        elif rounds[-1].get("challengeResult"):
            response.update(issueTokens=True, failAuthentication=False)
        else:
            response.update(issueTokens=False, failAuthentication=True)
    elif source == "CreateAuthChallenge_Authentication":
        nonce = secrets.token_hex(6)
        response["publicChallengeParameters"] = {"nonce": nonce}
        response["privateChallengeParameters"] = {"expected": nonce[::-1]}
        response["challengeMetadata"] = "REVERSED_NONCE"
    elif source == "VerifyAuthChallengeResponse_Authentication":
        expected = request["privateChallengeParameters"]["expected"]
        response["answerCorrect"] = request.get("challengeAnswer") == expected
    return event
'''


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(out)!r}")


def _lock_out(fail, budget_s: float) -> list[tuple[str, str]]:
    """Repeat the wrong sign-in ``fail`` until a lockout still holds 5 s after the last counted
    failure, so the right password is tried well inside it; raise past the budget.
    """
    deadline = time.monotonic() + budget_s
    counted_at = time.monotonic()
    answers: list[tuple[str, str]] = []
    while True:
        got = _refused(fail)
        answers.append(got)
        if got == _INCORRECT:
            counted_at = time.monotonic()
        elif got != _LOCKED:
            raise AssertionError(f"a wrong password answered {got!r}; answers so far {answers!r}")
        elif time.monotonic() - counted_at >= 5:
            return answers
        if time.monotonic() > deadline:
            raise AssertionError(f"no lockout held 5 s in {budget_s}s: {answers!r}")
        if got == _LOCKED:
            # Attempts made while locked out do not count, so wait the lockout out.
            time.sleep(1)

def _drop(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _zip_trigger() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("trigger.py", _TRIGGER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying only while the new role cannot yet be assumed."""
    code = _zip_trigger()
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="trigger.handler", Code={"ZipFile": code}, Timeout=5,
                MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


# timing:real-time — cooldown: 15 s https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow-things-to-know.html
@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """CUSTOM_AUTH sign-ins failed by wrong challenge answers, one more than the wrong passwords
    that lock another user of the pool out, are refused but lock nothing out: the user's password
    signs in right after them, and so does the right challenge answer.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow-things-to-know.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-challenge.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-cauth-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-cauth-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_drop(lambda: lam.delete_function(FunctionName=fn_name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cauth-"),
        UserPoolTier="LITE",
        LambdaConfig={"DefineAuthChallenge": fn_arn, "CreateAuthChallenge": fn_arn,
                      "VerifyAuthChallengeResponse": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_drop(lambda pid=pool_id: idp.delete_user_pool(UserPoolId=pid),
                         "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-triggers", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="custom-app",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user, control = "riddler", "guesser"
    for name in (user, control):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_PASSWORD,
                                    Permanent=True)

    def password_sign_in(name: str, password: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )

    # Control: wrong passwords do lock a user of this pool out.
    answers = _lock_out(lambda: password_sign_in(control, _PASSWORD + "x"), _LOCKOUT_BUDGET_S)
    threshold = answers.index(_LOCKED)
    assert threshold > 0, f"the first wrong password answered {answers[0]!r}"
    held = _refused(lambda: password_sign_in(control, _PASSWORD))
    assert held == _LOCKED, f"the control user's right password answered {held!r}"

    def challenge() -> tuple[str, str]:
        out = idp.initiate_auth(ClientId=client_id, AuthFlow="CUSTOM_AUTH",
                                AuthParameters={"USERNAME": user})
        assert out.get("ChallengeName") == "CUSTOM_CHALLENGE", (
            f"CUSTOM_AUTH answered challenge {out.get('ChallengeName')!r}"
        )
        assert "AuthenticationResult" not in out, "CUSTOM_AUTH issued tokens before any answer"
        return out["Session"], out["ChallengeParameters"]["nonce"]

    def answer(session: str, text: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE", Session=session,
            ChallengeResponses={"USERNAME": user, "ANSWER": text},
        )

    misses = []
    for _ in range(threshold + 1):
        session, nonce = challenge()
        # The nonce itself is wrong: the trigger expects it reversed.
        misses.append(_refused(lambda s=session, n=nonce: answer(s, n)))
    assert misses == [_INCORRECT] * len(misses), f"the wrong answers answered {misses!r}"

    by_password = password_sign_in(user, _PASSWORD)["AuthenticationResult"]
    who = idp.get_user(AccessToken=by_password["AccessToken"])["Username"]
    assert who == user, f"the password sign-in token resolves to {who!r}"

    session, nonce = challenge()
    done = answer(session, nonce[::-1])
    assert "ChallengeName" not in done, f"the right answer led to {done.get('ChallengeName')!r}"
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == user, f"the custom sign-in token resolves to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
