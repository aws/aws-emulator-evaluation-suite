"""define-auth-challenge-unusable-output-refuses-custom-sign-in-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "define-auth-challenge-unusable-output-refuses-custom-sign-in-rejected"
GROUP = "auth-triggers"
SERVICES = ["cognito-idp"]

_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")
_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")

# The define-challenge step answers per user: a "-nulldef-" user gets no output at all, a
# "-mistyped-" user gets a string where issueTokens must be a boolean, everyone else gets a
# well-formed custom challenge.
_SPLIT_HANDLER = '''
def handler(event, context):
    name = event["userName"]
    out = event["response"]
    if event["triggerSource"] == "DefineAuthChallenge_Authentication":
        if "-nulldef-" in name:
            return None
        out["challengeName"] = "CUSTOM_CHALLENGE"
        out["failAuthentication"] = False
        out["issueTokens"] = "later" if "-mistyped-" in name else False
        history = event["request"]["session"]
        if history and history[-1]["challengeResult"] and "-mistyped-" not in name:
            out["issueTokens"] = True
    elif event["triggerSource"] == "CreateAuthChallenge_Authentication":
        out["publicChallengeParameters"] = {"riddle": "tide"}
        out["privateChallengeParameters"] = {"expected": "lighthouse"}
    elif event["triggerSource"] == "VerifyAuthChallengeResponse_Authentication":
        req = event["request"]
        out["answerCorrect"] = req["challengeAnswer"] == req["privateChallengeParameters"]["expected"]
    return event
'''

# The same three steps with one well-formed answer for every user.
_UNIFORM_HANDLER = '''
def handler(event, context):
    out = event["response"]
    if event["triggerSource"] == "DefineAuthChallenge_Authentication":
        history = event["request"]["session"]
        done = bool(history) and history[-1]["challengeResult"]
        out["issueTokens"] = done
        out["failAuthentication"] = False
        if not done:
            out["challengeName"] = "CUSTOM_CHALLENGE"
    elif event["triggerSource"] == "CreateAuthChallenge_Authentication":
        out["publicChallengeParameters"] = {"riddle": "tide"}
        out["privateChallengeParameters"] = {"expected": "lighthouse"}
    elif event["triggerSource"] == "VerifyAuthChallengeResponse_Authentication":
        req = event["request"]
        out["answerCorrect"] = req["challengeAnswer"] == req["privateChallengeParameters"]["expected"]
    return event
'''

_NO_JSON = ("InvalidLambdaResponseException", "Invalid lambda function output : Invalid JSON")
_UNRECOGNISED = ("InvalidLambdaResponseException", "Unrecognizable lambda output")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("trigger.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(out)!r}")


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="trigger.handler", Code={"ZipFile": _zip(_SPLIT_HANDLER)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the trigger function was never created")


def _start(cip, pool_id: str, client_id: str, username: str):
    return cip.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="CUSTOM_AUTH",
        AuthParameters={"USERNAME": username},
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Custom sign-in is refused with InvalidLambdaResponseException when the define-challenge
    trigger returns no output or a non-boolean issueTokens, while a sibling user is challenged;
    once the trigger answers well-formed output, the same request is challenged and signs in.
    """
    cip = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    pool = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-defchal-"),
        DeletionProtection="INACTIVE", UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert _POOL_ID.match(pool_id), f"user pool id {pool_id!r} is not of the documented form"
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id, ClientName="defchal-app",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    role = ctx.unique_name("sim2real-behav-cip-defchal-role-")
    # No log permissions: the trigger writes no log group that could outlive the check.
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-cip-defchal-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=fn, StatementId="cognito-idp-trigger",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"])
    cip.update_user_pool(
        UserPoolId=pool_id, DeletionProtection="INACTIVE",
        LambdaConfig={"DefineAuthChallenge": fn_arn, "CreateAuthChallenge": fn_arn,
                      "VerifyAuthChallengeResponse": fn_arn},
    )

    users = {}
    for kind in ("steady", "nulldef", "mistyped"):
        users[kind] = ctx.unique_name(f"sim2real-{kind}-")
        cip.admin_create_user(UserPoolId=pool_id, Username=users[kind], MessageAction="SUPPRESS")

    control = _start(cip, pool_id, client_id, users["steady"])
    assert control.get("ChallengeName") == "CUSTOM_CHALLENGE", (
        f"the well-formed trigger answer offered {control.get('ChallengeName')!r}, not CUSTOM_CHALLENGE"
    )
    assert control.get("ChallengeParameters", {}).get("riddle") == "tide", (
        f"the challenge did not carry the create step's parameters: {control.get('ChallengeParameters')!r}"
    )

    got = _refusal(lambda: _start(cip, pool_id, client_id, users["nulldef"]))
    assert got == _NO_JSON, f"a define step returning no output gave {got!r}, expected {_NO_JSON!r}"
    got = _refusal(lambda: _start(cip, pool_id, client_id, users["mistyped"]))
    assert got == _UNRECOGNISED, (
        f"a define step with a string issueTokens gave {got!r}, expected {_UNRECOGNISED!r}"
    )

    lam.update_function_code(FunctionName=fn, ZipFile=_zip(_UNIFORM_HANDLER))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for kind in ("nulldef", "mistyped"):
        again = _start(cip, pool_id, client_id, users[kind])
        assert again.get("ChallengeName") == "CUSTOM_CHALLENGE", (
            f"after the trigger was fixed, the {kind} user was offered {again.get('ChallengeName')!r}"
        )
        done = cip.admin_respond_to_auth_challenge(
            UserPoolId=pool_id, ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE",
            Session=again["Session"],
            ChallengeResponses={"USERNAME": users[kind], "ANSWER": "lighthouse"},
        )
        token = done.get("AuthenticationResult", {}).get("AccessToken", "")
        assert _JWT.match(token), f"the right answer for the {kind} user issued no access token: {sorted(done)!r}"
        me = cip.get_user(AccessToken=token)
        assert me["Username"] == users[kind], (
            f"the {kind} user's token reads back as a different user ({len(me['Username'])} chars)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
