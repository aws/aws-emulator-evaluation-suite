"""unverified-ses-identity-as-pool-sender-refused."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unverified-ses-identity-as-pool-sender-refused"
GROUP = "email"
SERVICES = ["cognito-idp", "sesv2"]

_NOT_AUTHORIZED = "Cognito is not allowed to use your email identity"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)}")


def _pools_named(idp, name: str) -> list[str]:
    """Ids of the user pools called ``name``."""
    found = []
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        found += [p["Id"] for p in page["UserPools"] if p["Name"] == name]
    return found


def _sender(idp, pool_id: str) -> dict:
    """The pool's email configuration on a fresh read."""
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito's own sender refuses an SES identity whose policy does not let Cognito send
    (InvalidEmailRoleAccessPolicyException) and, once it does, as unverified; the pool keeps
    its default sender through both refusals and no refused create leaves a pool.
    """
    ses = ctx.client("sesv2")
    idp = ctx.client("cognito-idp")

    address = f"success+{secrets.token_hex(6)}@simulator.amazonses.com"
    ses.create_email_identity(EmailIdentity=address, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: ses.delete_email_identity(EmailIdentity=address), "NotFoundException")
    )
    identity = ses.get_email_identity(EmailIdentity=address)
    assert identity["IdentityType"] == "EMAIL_ADDRESS", (
        f"identity type is {identity['IdentityType']!r}, expected 'EMAIL_ADDRESS'"
    )
    assert identity["VerifiedForSendingStatus"] is False, (
        "a just-created address identity reports itself verified for sending"
    )
    source_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"
    cognito_sender = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": source_arn}

    # Positive control: the same pool on Cognito's own sender, no SourceArn, is accepted. No
    # verified identity can serve as the control: verifying one needs a mailbox link or DNS the
    # check does not own, so the two refusals below are told apart by the identity's policy.
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-sesfrom-ok-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    email = _sender(idp, pool_id)
    assert email.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in email, (
        f"the control pool reads back {email.get('EmailSendingAccount')!r} with "
        f"SourceArn present={'SourceArn' in email}"
    )

    refused_name = ctx.unique_name("sim2real-behav-sesfrom-")
    got = _refusal(
        lambda: idp.create_user_pool(
            PoolName=refused_name, EmailConfiguration=cognito_sender, UserPoolTags={"sim2real": CHECK}
        )
    )
    if got[0] != "InvalidEmailRoleAccessPolicyException":
        for stray in _pools_named(idp, refused_name):
            idp.delete_user_pool(UserPoolId=stray)
    assert got == ("InvalidEmailRoleAccessPolicyException", _NOT_AUTHORIZED), (
        f"creating a Cognito-sender pool on an identity Cognito may not use answered {got!r}"
    )
    leftover = _pools_named(idp, refused_name)
    assert leftover == [], f"the refused create left {len(leftover)} pool(s) of that name"

    got = _refusal(lambda: idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration=cognito_sender))
    assert got == ("InvalidEmailRoleAccessPolicyException", _NOT_AUTHORIZED), (
        f"switching to the Cognito sender on an identity Cognito may not use answered {got!r}"
    )
    email = _sender(idp, pool_id)
    assert email.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in email, (
        f"after the refused update the pool sends through {email.get('EmailSendingAccount')!r}, "
        f"SourceArn present={'SourceArn' in email}"
    )

    # Authorize Cognito on the identity: what is left to refuse is the missing verification.
    ses.create_email_identity_policy(
        EmailIdentity=address,
        PolicyName="cognito-sends",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
                "Action": ["ses:SendEmail", "ses:SendRawEmail"],
                "Resource": source_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {source_arn}",
    )
    # The new policy may take a moment to reach Cognito; poll until the answer moves on from it.
    deadline = time.monotonic() + max(10.0, min(40.0, _time_left(ctx) - 30.0))
    while True:
        got = _refusal(
            lambda: idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration=cognito_sender)
        )
        if got[0] != "InvalidEmailRoleAccessPolicyException" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == unverified, (
        f"switching to the Cognito sender on an authorized but unverified identity answered {got!r}"
    )
    email = _sender(idp, pool_id)
    assert email.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in email, (
        "after the second refused update the pool sends through "
        f"{email.get('EmailSendingAccount')!r}, SourceArn present={'SourceArn' in email}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
