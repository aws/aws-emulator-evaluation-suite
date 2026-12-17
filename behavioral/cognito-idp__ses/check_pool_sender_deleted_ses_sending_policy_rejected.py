"""pool-sender-deleted-ses-sending-policy-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-sender-deleted-ses-sending-policy-rejected"
GROUP = "email-sender"
SERVICES = ["cognito-idp", "ses"]

_POLICY_NAME = "cognito-user-pool-sender"
_NOT_ALLOWED = ("InvalidEmailRoleAccessPolicyException", "Cognito is not allowed to use your email identity")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll_window(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 40.0))


def _refusal_settles_on(ctx, attempt, expected: tuple[str, str]) -> tuple[str, str]:
    """Repeat the refused ``attempt`` until it answers ``expected`` or a bounded window ends.

    An SES policy change reaches Cognito after a moment, so the earlier answer may still come back.
    """
    deadline = time.monotonic() + _poll_window(ctx, 60.0)
    for _ in range(20):
        got = _refused(attempt)
        if got == expected or time.monotonic() > deadline:
            return got
        time.sleep(2)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito reads an SES identity's sending-authorization policy live: once granted it gets as far
    as SES verification, and after DeleteIdentityPolicy it is again not allowed to use the identity.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/sending-authorization-policies.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    sender = f"success+{secrets.token_hex(5)}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=sender)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=sender)))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{sender}"
    status = ses.get_identity_verification_attributes(Identities=[sender])["VerificationAttributes"]
    assert status.get(sender, {}).get("VerificationStatus") == "Pending", (
        f"a just-requested address identity reads {status.get(sender)!r}, expected Pending"
    )

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-sespolicy-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned a pool id of an unexpected form: {pool_id!r}"
    )
    assert re.fullmatch(
        rf"arn:aws:cognito-idp:{re.escape(ctx.region)}:{ctx.account}:userpool/{re.escape(pool_id)}",
        pool["Arn"],
    ), f"pool ARN has an unexpected form: {pool['Arn']!r}"

    def switch_sender():
        return idp.update_user_pool(
            UserPoolId=pool_id,
            EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn},
        )

    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )

    got = _refused(switch_sender)
    assert got == _NOT_ALLOWED, f"with no sending policy on the identity the update answered {got!r}"

    ses.put_identity_policy(
        Identity=sender,
        PolicyName=_POLICY_NAME,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
                "Action": ["ses:SendEmail", "ses:SendRawEmail"],
                "Resource": identity_arn,
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                    "ArnLike": {"aws:SourceArn": pool["Arn"]},
                },
            }],
        }),
    )
    ctx.on_cleanup(
        _teardown(lambda: ses.delete_identity_policy(Identity=sender, PolicyName=_POLICY_NAME))
    )
    got = _refusal_settles_on(ctx, switch_sender, unverified)
    assert got == unverified, f"once the policy grants this pool, the update answered {got!r}"

    ses.delete_identity_policy(Identity=sender, PolicyName=_POLICY_NAME)
    names = ses.list_identity_policies(Identity=sender)["PolicyNames"]
    assert names == [], f"SES still lists sending policies {names!r} after the delete"
    got = _refusal_settles_on(ctx, switch_sender, _NOT_ALLOWED)
    assert got == _NOT_ALLOWED, f"after the policy was deleted the update answered {got!r}"

    config = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("EmailConfiguration", {})
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"after three refused updates the pool reads back {config!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
