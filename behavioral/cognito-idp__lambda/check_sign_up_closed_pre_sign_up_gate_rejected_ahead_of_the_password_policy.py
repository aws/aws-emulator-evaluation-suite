"""sign-up-closed-pre-sign-up-gate-rejected-ahead-of-the-password-policy."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-closed-pre-sign-up-gate-rejected-ahead-of-the-password-policy"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_GATE_SOURCE = '''
import os


def handler(event, context):
    if os.environ.get("SIGNUP_GATE") == "closed":
        raise Exception("registrations are closed")
    event["response"]["autoConfirmUser"] = True
    return event
'''

_TOO_SHORT = "Shortpw1"
_COMPLIANT = "Compliant42Passphrase"
_POLICY_REFUSAL = (
    "InvalidPasswordException",
    "Password did not conform with policy: Password not long enough",
)
_GATE_REFUSAL = (
    "UserLambdaValidationException",
    "PreSignUp failed with error registrations are closed.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _gate_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": _zip(_GATE_SOURCE)}, Timeout=5,
                Environment={"Variables": {"SIGNUP_GATE": "closed"}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _status(idp, pool_id: str, username: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:precedence", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """SignUp runs the pre sign-up trigger before it applies the password policy: a refusing trigger
    with a short password gives UserLambdaValidationException rather than InvalidPasswordException,
    and once the trigger allows, the policy refuses that password with InvalidPasswordException.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-gate-")

    role_arn = _execution_role(ctx, iam, ctx.unique_name("sim2real-xsvc-gate-role-"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _gate_function(ctx, lam, fn_name, role_arn)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-gate-pool-"),
        Policies={"PasswordPolicy": {"MinimumLength": 12, "RequireUppercase": True,
                                     "RequireLowercase": True, "RequireNumbers": True,
                                     "RequireSymbols": False}},
        LambdaConfig={"PreSignUp": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="cognito-pre-sign-up",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="gate-client",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    first = ctx.unique_name("sim2real-first-")
    second = ctx.unique_name("sim2real-second-")
    missing = ("UserNotFoundException", "User does not exist.")

    # The trigger refuses every sign-up; a compliant password reaches it and is refused there.
    got = _refusal(lambda: idp.sign_up(ClientId=client_id, Username=second, Password=_COMPLIANT))
    assert got == _GATE_REFUSAL, f"compliant password with the gate closed gave {got!r}"
    # Both a closed gate and a short password apply; the trigger's refusal is the one returned.
    got = _refusal(lambda: idp.sign_up(ClientId=client_id, Username=first, Password=_TOO_SHORT))
    assert got == _GATE_REFUSAL, (
        f"short password with the gate closed gave {got!r}, expected the trigger's refusal "
        f"{_GATE_REFUSAL!r} rather than the policy's {_POLICY_REFUSAL!r}"
    )
    for name in (first, second):
        got = _refusal(lambda n=name: _status(idp, pool_id, n))
        assert got == missing, f"a refused sign-up left a user behind: AdminGetUser gave {got!r}"

    lam.update_function_configuration(FunctionName=fn_name,
                                      Environment={"Variables": {"SIGNUP_GATE": "open"}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    got = _refusal(lambda: idp.sign_up(ClientId=client_id, Username=first, Password=_TOO_SHORT))
    assert got == _POLICY_REFUSAL, f"short password with the gate open gave {got!r}"
    got = _refusal(lambda: _status(idp, pool_id, first))
    assert got == missing, f"the short-password sign-up created a user: {got!r}"

    out = idp.sign_up(ClientId=client_id, Username=first, Password=_COMPLIANT)
    assert out["UserConfirmed"] is True, (
        f"the open gate auto-confirms, but SignUp reported UserConfirmed={out['UserConfirmed']!r}"
    )
    status = _status(idp, pool_id, first)
    assert status == "CONFIRMED", f"AdminGetUser reported {status!r} for the auto-confirmed user"
    tokens = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                               AuthParameters={"USERNAME": first, "PASSWORD": _COMPLIANT})
    assert tokens["AuthenticationResult"]["TokenType"] == "Bearer", (
        f"sign-in with the accepted password returned {sorted(tokens)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
