"""cognito-sender-explicit-deny-policy-overrides-allow-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cognito-sender-explicit-deny-policy-overrides-allow-rejected"
GROUP = "sending-authorization"
SERVICES = ["cognito-idp", "ses"]

_ALLOW_NAME = "cognito-allow"
_DENY_NAME = "cognito-deny"
_COGNITO_MAIL = "email.cognito-idp.amazonaws.com"
_DENIED = ("InvalidEmailRoleAccessPolicyException", "Cognito is not allowed to use your email identity")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal_of(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; raises when it is accepted instead."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, it returned keys {sorted(accepted)}")


def _statement(ctx, effect: str, identity_arn: str, pool_arn: str) -> str:
    """A one-statement identity policy with ``effect`` for Cognito acting for ``pool_arn``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": effect,
            "Principal": {"Service": _COGNITO_MAIL},
            "Action": ["SES:SendEmail", "SES:SendRawEmail"],
            "Resource": identity_arn,
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": pool_arn},
            },
        }],
    })


def _until(ctx, call, wanted) -> tuple[str, str]:
    """Re-send ``call`` until its refusal satisfies ``wanted``: Cognito sees a changed identity
    policy only after a delay. Returns the last refusal seen."""
    delay = 1.0
    for _ in range(10):
        seen = _refusal_of(call)
        remaining = ctx.time_left()
        if wanted(seen) or (remaining is not None and remaining < 60):
            return seen
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    return seen


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SES evaluates every policy on an identity for Cognito: a second policy denying the pool
    overrides an allowing one and the pool is refused, and deleting the Deny lifts the refusal.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/sending-authorization-identity-owner-tasks-policy.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    mailbox = f"success+{secrets.token_hex(5)}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=mailbox)
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=mailbox))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{mailbox}"
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )

    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-sesdeny-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the created pool id does not read '<region>_<alphanumerics>' ({len(pool_id)} chars)"
    )
    arn_form = rf"arn:[^:]+:cognito-idp:{re.escape(ctx.region)}:{ctx.account}:userpool/{pool_id}"
    assert re.fullmatch(arn_form, pool_arn), "the created pool ARN is not this account's userpool"
    from_identity = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}

    def use_identity():
        return idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration=from_identity)

    ses.put_identity_policy(
        Identity=mailbox, PolicyName=_ALLOW_NAME,
        Policy=_statement(ctx, "Allow", identity_arn, pool_arn),
    )
    # Positive control: with the Allow alone, only the identity's verification stops the pool.
    got = _until(ctx, use_identity, lambda seen: seen != _DENIED)
    assert got == unverified, f"with only the allowing policy the update was answered {got!r}"

    ses.put_identity_policy(
        Identity=mailbox, PolicyName=_DENY_NAME,
        Policy=_statement(ctx, "Deny", identity_arn, pool_arn),
    )
    names = ses.list_identity_policies(Identity=mailbox)["PolicyNames"]
    assert sorted(names) == sorted([_ALLOW_NAME, _DENY_NAME]), (
        f"the identity lists policies {sorted(names)!r}, expected both the Allow and the Deny"
    )
    got = _until(ctx, use_identity, lambda seen: seen == _DENIED)
    assert got == _DENIED, f"with an explicit Deny beside the Allow the update was answered {got!r}"
    pool_email = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]
    assert "SourceArn" not in pool_email, "the denied update still set a FROM identity on the pool"

    ses.delete_identity_policy(Identity=mailbox, PolicyName=_DENY_NAME)
    names = ses.list_identity_policies(Identity=mailbox)["PolicyNames"]
    assert names == [_ALLOW_NAME], f"after deleting the Deny the identity lists {names!r}"
    got = _until(ctx, use_identity, lambda seen: seen != _DENIED)
    assert got == unverified, f"after the Deny was deleted the update was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
