"""verification-code-custom-message-malformed-reply-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verification-code-custom-message-malformed-reply-rejected"
GROUP = "rejection"
SERVICES = ["cognito-idp"]

# The trigger answers with the event it was handed, except for one member, for whom it answers
# with a bare string that is not a trigger response.
_HANDLER = (
    "def handler(event, context):\n"
    "    if event.get('userName') == 'garbled-member':\n"
    "        return 'not a trigger response'\n"
    "    return event\n"
)
_INBOX = "success@simulator.amazonses.com"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _discard(call, *missing):
    """A teardown running ``call``; only the listed not-found codes count as already gone."""

    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _zipped(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return buf.getvalue()


def _function(ctx, iam, lam):
    """A Python function behind a role Lambda may assume; returns its (name, ARN)."""
    role = ctx.unique_name("sim2real-cmsg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_discard(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-cmsg-fn-")
    # A freshly created role takes a few seconds before Lambda can assume it.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zipped(_HANDLER)}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_discard(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _signed_in(idp, pool_id, client_id, name, secret):
    """Create a member holding an unverified email address and return its access token."""
    idp.admin_create_user(
        UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _INBOX}, {"Name": "email_verified", "Value": "false"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=secret, Permanent=True)
    answer = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": secret},
    )
    return answer["AuthenticationResult"]["AccessToken"]


def _email_state(idp, token):
    attrs = {a["Name"]: a["Value"] for a in idp.get_user(AccessToken=token)["UserAttributes"]}
    return attrs.get("email"), attrs.get("email_verified")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetUserAttributeVerificationCode fails with InvalidLambdaResponseException when the
    CustomMessage trigger answers with something other than the event; the same trigger's valid
    answer for another member delivers, and the refused member succeeds once the trigger is gone."""
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn_name, fn_arn = _function(ctx, iam, lam)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmsg-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_discard(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="verify-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    secret = "Custom!Message7reply"
    garbled = _signed_in(idp, pool_id, client_id, "garbled-member", secret)
    plain = _signed_in(idp, pool_id, client_id, "plain-member", secret)

    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={"CustomMessage": fn_arn})
    attached = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("LambdaConfig", {})
    assert attached.get("CustomMessage") == fn_arn, f"LambdaConfig after attaching: {attached!r}"

    sent = idp.get_user_attribute_verification_code(AccessToken=plain, AttributeName="email")
    details = sent["CodeDeliveryDetails"]
    assert (details["DeliveryMedium"], details["AttributeName"]) == ("EMAIL", "email"), (
        f"the member whose trigger reply is the event: delivery details {details!r}"
    )

    got = _refusal(
        lambda: idp.get_user_attribute_verification_code(AccessToken=garbled, AttributeName="email")
    )
    expected = ("InvalidLambdaResponseException", "Unrecognizable lambda output")
    assert got == expected, f"a CustomMessage reply that is not the event: expected {expected!r}, got {got!r}"
    state = _email_state(idp, garbled)
    assert state == (_INBOX, "false"), f"the refused member's email and email_verified are {state!r}"

    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={})
    detached = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("LambdaConfig", {})
    assert "CustomMessage" not in detached, f"LambdaConfig after detaching: {detached!r}"
    again = idp.get_user_attribute_verification_code(AccessToken=garbled, AttributeName="email")
    redelivered = again["CodeDeliveryDetails"]
    assert (redelivered["DeliveryMedium"], redelivered["AttributeName"]) == ("EMAIL", "email"), (
        f"without the trigger the refused member's delivery details are {redelivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
