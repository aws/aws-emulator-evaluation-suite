"""sign-up-client-metadata-steers-pre-sign-up-trigger-denial-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-client-metadata-steers-pre-sign-up-trigger-denial-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

SECRET = "Gr33n-Lantern-Pass!9"

# The trigger acts only on what arrives in request.clientMetadata: "verdict" picks the outcome
# and "ticket" is echoed in a denial, so the caller can read back exactly what the trigger saw.
_TRIGGER_SRC = '''
def handler(event, context):
    meta = event["request"].get("clientMetadata") or {}
    verdict = meta.get("verdict")
    if verdict == "deny":
        raise Exception("signup held for ticket " + str(meta.get("ticket")))
    if verdict == "confirm":
        event["response"]["autoConfirmUser"] = True
    return event
'''


def _zip_source(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _gone_ok(undo, *missing: str):
    """Cleanup callable: run ``undo`` and raise unless the error says the resource is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drain_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while True:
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
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} still present after {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> dict:
    """The error body ``fn`` raises; an unexpected success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _trigger_function(ctx) -> str:
    """Create the trigger function under a role of its own and return its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-xsvc-psu-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-psu-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source(_TRIGGER_SRC)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn_arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:e2e",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp hands its ClientMetadata to the pre sign-up trigger: the map alone decides whether
    the user is auto-confirmed or refused, and a refusal carries the value the trigger received.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _trigger_function(ctx)

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-psu-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_gone_ok(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-presignup", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
        SourceAccount=ctx.account,
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-psu-app-"),
        GenerateSecret=False, ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH",
                                                 "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    # Control: the trigger runs, but with no ClientMetadata it leaves the user unconfirmed.
    plain = ctx.unique_name("sim2real-plain-")
    out = cog.sign_up(ClientId=client_id, Username=plain, Password=SECRET)
    assert out["UserConfirmed"] is False, (
        f"SignUp without ClientMetadata reported UserConfirmed={out['UserConfirmed']!r}, "
        f"expected False"
    )
    status = cog.admin_get_user(UserPoolId=pool_id, Username=plain)["UserStatus"]
    assert status == "UNCONFIRMED", f"user signed up without metadata is {status!r}"

    # The map reaches the trigger: verdict=confirm auto-confirms, read back independently.
    confirmed = ctx.unique_name("sim2real-meta-")
    out = cog.sign_up(ClientId=client_id, Username=confirmed, Password=SECRET,
                      ClientMetadata={"verdict": "confirm"})
    assert out["UserConfirmed"] is True, (
        f"SignUp with ClientMetadata verdict=confirm reported "
        f"UserConfirmed={out['UserConfirmed']!r}, expected True"
    )
    status = cog.admin_get_user(UserPoolId=pool_id, Username=confirmed)["UserStatus"]
    assert status == "CONFIRMED", f"user auto-confirmed through ClientMetadata is {status!r}"

    # ValidationData is a different map: verdict=deny there is not seen as clientMetadata.
    other_map = ctx.unique_name("sim2real-vdata-")
    out = cog.sign_up(ClientId=client_id, Username=other_map, Password=SECRET,
                      ValidationData=[{"Name": "verdict", "Value": "deny"}])
    assert out["UserConfirmed"] is False, (
        f"SignUp with verdict=deny only in ValidationData reported "
        f"UserConfirmed={out['UserConfirmed']!r}, expected an unrefused, unconfirmed user"
    )

    # Refusal: verdict=deny makes the trigger throw, echoing the ticket it was handed.
    ticket = str(int(time.time() * 1000))
    held = ctx.unique_name("sim2real-held-")
    err = _refusal(lambda: cog.sign_up(
        ClientId=client_id, Username=held, Password=SECRET,
        ClientMetadata={"verdict": "deny", "ticket": ticket},
    ))
    got = (err["Code"], err["Message"])
    want = ("UserLambdaValidationException",
            f"PreSignUp failed with error signup held for ticket {ticket}.")
    assert got == want, f"refused SignUp answered {got!r}, expected {want!r}"
    missing = _refusal(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=held))
    got = (missing["Code"], missing["Message"])
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up left a user behind: AdminGetUser answered {got!r}"
    )

    # Restore: the same username with verdict=confirm now signs up and can sign in.
    out = cog.sign_up(ClientId=client_id, Username=held, Password=SECRET,
                      ClientMetadata={"verdict": "confirm"})
    assert out["UserConfirmed"] is True, (
        f"retrying the refused username with verdict=confirm gave "
        f"UserConfirmed={out['UserConfirmed']!r}"
    )
    auth = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": held, "PASSWORD": SECRET},
    )
    access = auth.get("AuthenticationResult", {}).get("AccessToken")
    assert access, f"the restored user could not sign in: {sorted(auth)!r}"
    who = cog.get_user(AccessToken=access)["Username"]
    assert who == held, f"GetUser for the restored user's token named {who!r}, expected {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
