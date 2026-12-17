"""custom-from-address-follows-ses-identity-policy-put-and-delete-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-from-address-follows-ses-identity-policy-put-and-delete-rejected"
GROUP = "email"
SERVICES = ["cognito-idp", "ses"]

# How long a sending authorization policy change may take to reach Cognito.
_SETTLE_S = 40.0

_NO_SENDING_AUTHORIZATION = "Cognito is not allowed to use your email identity"

# The VerificationStatus values the SES model defines.
_VERIFICATION_STATES = {"Pending", "Success", "Failed", "TemporaryFailure", "NotStarted"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, yet it succeeded: {answer!r}")


def _refusal_settles(fn, target: tuple[str, str], budget_s: float) -> tuple[str, str]:
    """Re-send ``fn`` until its refusal is ``target`` or the budget ends: a policy change in SES
    reaches Cognito after a short while."""
    deadline = time.monotonic() + budget_s
    got = _refused(fn)
    for _ in range(10):
        if got == target or time.monotonic() > deadline:
            break
        time.sleep(2.0)
        got = _refused(fn)
    return got


def _email_settings(idp, pool_id: str) -> dict:
    """The pool's EmailConfiguration as DescribeUserPool reports it."""
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito accepts a custom FROM identity only while its SES policy trusts Cognito: refused
    before PutIdentityPolicy, then only as unverified (verification is never completed), refused
    again after DeleteIdentityPolicy; the pool keeps its default sender throughout.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    tag = ctx.unique_name("sim2real-xsvc-from-").lower()
    address = f"success+{tag}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=address)))
    attrs = ses.get_identity_verification_attributes(Identities=[address])["VerificationAttributes"]
    assert attrs.get(address, {}).get("VerificationStatus") in _VERIFICATION_STATES, (
        f"a just-requested address identity reads {attrs.get(address)!r}, "
        f"expected a VerificationStatus in {sorted(_VERIFICATION_STATES)!r}"
    )
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"

    # Positive control: the default sender with no SourceArn needs nothing from SES.
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-from-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned an Id of {len(pool_id)} characters, not <region>_<suffix>"
    )
    arn_shape = (rf"arn:[^:]+:cognito-idp:{re.escape(ctx.region)}:{ctx.account}"
                 rf":userpool/{re.escape(pool_id)}")
    assert re.fullmatch(arn_shape, pool_arn), (
        "CreateUserPool returned an Arn that is not the userpool ARN of the pool's own Id"
    )
    settings = _email_settings(idp, pool_id)
    assert settings.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in settings, (
        f"the control pool reads back {settings!r}"
    )

    custom_from = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}

    def switch():
        return idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration=custom_from)

    unauthorized = ("InvalidEmailRoleAccessPolicyException", _NO_SENDING_AUTHORIZATION)
    got = _refused(switch)
    assert got == unauthorized, f"an identity with no sending authorization policy gave {got!r}"
    assert ses.list_identity_policies(Identity=address)["PolicyNames"] == [], (
        "the identity holds a policy before the check wrote one"
    )

    policy_name = "cognito-from"
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
            "Action": ["SES:SendEmail", "SES:SendRawEmail"],
            "Resource": identity_arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnLike": {"aws:SourceArn": pool_arn}},
        }],
    })
    ses.put_identity_policy(Identity=address, PolicyName=policy_name, Policy=policy)
    stored = ses.get_identity_policies(Identity=address, PolicyNames=[policy_name])["Policies"]
    assert json.loads(stored.get(policy_name, "{}")) == json.loads(policy), (
        f"GetIdentityPolicies returned {sorted(stored)!r} rather than the policy just put"
    )

    # Authorized, the identity now fails only SES verification.
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )
    got = _refusal_settles(switch, unverified, _SETTLE_S)
    assert got == unverified, f"once the policy trusts Cognito the switch answered {got!r}"

    ses.delete_identity_policy(Identity=address, PolicyName=policy_name)
    names = ses.list_identity_policies(Identity=address)["PolicyNames"]
    assert names == [], f"after DeleteIdentityPolicy the identity still lists {names!r}"

    got = _refusal_settles(switch, unauthorized, _SETTLE_S)
    assert got == unauthorized, f"after the policy was deleted the switch answered {got!r}"

    settings = _email_settings(idp, pool_id)
    assert settings.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in settings, (
        f"after the refused switches the pool reads back {settings!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
