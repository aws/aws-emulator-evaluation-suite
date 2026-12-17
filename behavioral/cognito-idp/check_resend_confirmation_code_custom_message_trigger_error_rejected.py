"""resend-confirmation-code-custom-message-trigger-error-rejected."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resend-confirmation-code-custom-message-trigger-error-rejected"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_REASON = "resend withheld for this caller"

# The trigger approves every message unless the caller's ClientMetadata asks it to refuse.
_SOURCE = f"""
def handler(event, context):
    meta = event.get("request", {{}}).get("clientMetadata") or {{}}
    if meta.get("verdict") == "refuse":
        raise RuntimeError({_REASON!r})
    return event
"""



def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return buf.getvalue()


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {sorted(out)!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ResendConfirmationCode fails with UserLambdaValidationException carrying the error a custom
    message trigger raised, and the user stays UNCONFIRMED; the trigger's approval sends the code.
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-resend-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-resend-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="gate.handler", Code={"ZipFile": _zip(_SOURCE)},
                Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while lam.get_function_configuration(FunctionName=fn_name)["State"] != "Active":
        assert time.monotonic() < deadline, "the trigger function never became Active"
        time.sleep(2)

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-resend-gate", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceAccount=ctx.account,
    )
    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-resend-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-resend-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    # A labelled simulator address keeps this run's sends apart from any other sender's.
    mailbox = f"success+{secrets.token_hex(6)}@simulator.amazonses.com"
    password = "Hw2&" + secrets.token_hex(8) + "Tp"
    # SignUp's own message also passes through the trigger. A sign-up the trigger could not yet
    # be invoked for still stores its user, so each attempt takes a fresh name.
    username = None
    for attempt in range(6):
        candidate = ctx.unique_name(f"sim2real-resend-user{attempt}-")
        try:
            signed = cog.sign_up(ClientId=client_id, Username=candidate, Password=password,
                                 UserAttributes=[{"Name": "email", "Value": mailbox}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        assert signed["UserConfirmed"] is False, (
            f"SignUp answered UserConfirmed={signed['UserConfirmed']!r}"
        )
        username = candidate
        break

    expected = {"AttributeName": "email", "DeliveryMedium": "EMAIL", "Destination": "s***@s***"}
    sent = cog.resend_confirmation_code(ClientId=client_id, Username=username)
    assert sent["CodeDeliveryDetails"] == expected, (
        f"an approving trigger answered with delivery details {sent['CodeDeliveryDetails']!r}"
    )

    got = _refusal(lambda: cog.resend_confirmation_code(
        ClientId=client_id, Username=username, ClientMetadata={"verdict": "refuse"}))
    assert got == ("UserLambdaValidationException",
                   f"CustomMessage failed with error {_REASON}."), (
        f"a raising trigger answered {got!r}"
    )

    status = cog.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "UNCONFIRMED", f"after the refused resend the user is {status!r}"

    again = cog.resend_confirmation_code(ClientId=client_id, Username=username)
    assert again["CodeDeliveryDetails"] == expected, (
        f"after the refusal an approving trigger answered {again['CodeDeliveryDetails']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
