"""default-sender-from-address-rejected-ahead-of-ses-verification."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-sender-from-address-rejected-ahead-of-ses-verification"
GROUP = "email-sender"
SERVICES = ["cognito-idp", "ses"]

_FROM_REFUSAL = (
    "InvalidParameterException",
    "Cannot configure From email address for default email configuration",
)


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


def _email_config(idp, pool_id: str) -> dict:
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("EmailConfiguration", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito's default sender takes no From address: it is refused with or without an SES SourceArn,
    ahead of the SES verification refusal that the same SourceArn alone draws.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_EmailConfigurationType.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    sender = f"success+{secrets.token_hex(5)}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=sender)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=sender)))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{sender}"
    ses.put_identity_policy(
        Identity=sender,
        PolicyName="default-sender-may-send",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
                "Action": ["ses:SendEmail", "ses:SendRawEmail"],
                "Resource": identity_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )
    ctx.on_cleanup(
        _teardown(lambda: ses.delete_identity_policy(Identity=sender, PolicyName="default-sender-may-send"))
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-sesfrom-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned a pool id of an unexpected form: {pool_id!r}"
    )

    # Legal neighbour of From: a reply-to address is accepted on the default sender and stored.
    reply_to = f"reply-{secrets.token_hex(4)}@example.com"
    idp.update_user_pool(
        UserPoolId=pool_id,
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "ReplyToEmailAddress": reply_to},
    )
    config = _email_config(idp, pool_id)
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT", "ReplyToEmailAddress": reply_to}, (
        f"the reply-to update reads back {config!r}"
    )
    baseline = dict(config)

    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )
    source_only = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}
    # The new sending policy reaches Cognito after a moment; until then it answers "not allowed".
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 40.0)))
    for _ in range(20):
        got = _refused(lambda: idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration=source_only))
        if got == unverified or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == unverified, f"the SourceArn alone answered {got!r}"

    from_header = f"Pool Sender <{sender}>"
    got = _refused(
        lambda: idp.update_user_pool(
            UserPoolId=pool_id, EmailConfiguration=dict(source_only, From=from_header)
        )
    )
    assert got == _FROM_REFUSAL, f"From beside the unverified SourceArn answered {got!r}"

    got = _refused(
        lambda: idp.update_user_pool(
            UserPoolId=pool_id,
            EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "From": from_header},
        )
    )
    assert got == _FROM_REFUSAL, f"From with no SourceArn answered {got!r}"

    config = _email_config(idp, pool_id)
    assert config == baseline, f"after the refused updates the pool reads back {config!r}, not {baseline!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
