"""ses-policy-explicit-deny-overrides-cognito-allow-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ses-policy-explicit-deny-overrides-cognito-allow-rejected"
GROUP = "email"
SERVICES = ["cognito-idp", "ses"]

_POLICY_REFUSED = ("InvalidEmailRoleAccessPolicyException", "Cognito is not allowed to use your email identity")
_POLICY_NAME = "cognito-sender-rules"
_COGNITO = {"Service": "email.cognito-idp.amazonaws.com"}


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
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {sorted(result)!r}")


def _settled_refusal(ctx, fn, settled, what: str) -> tuple[str, str]:
    """Poll ``fn``'s refusal until ``settled(refusal)``; SES policy changes reach Cognito late."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 30.0)))
    while True:
        got = _refusal(fn)
        if settled(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still answered {got!r} when the wait ran out")
        time.sleep(2)


def _document(ctx, identity_arn: str, *, deny: bool) -> dict:
    """An Allow for Cognito in this account, with an explicit Deny of the same sends if asked."""
    statements = [{
        "Sid": "LetCognitoSend",
        "Effect": "Allow",
        "Principal": _COGNITO,
        "Action": ["ses:SendEmail", "ses:SendRawEmail"],
        "Resource": identity_arn,
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]
    if deny:
        statements.append({
            "Sid": "StopCognito",
            "Effect": "Deny",
            "Principal": _COGNITO,
            "Action": ["ses:SendEmail", "ses:SendRawEmail"],
            "Resource": identity_arn,
        })
    return {"Version": "2012-10-17", "Statement": statements}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny for Cognito in an SES identity's policy outweighs the Allow beside it, so
    the pool cannot take the identity as sender; replacing the policy under the same name with
    the Allow alone lets Cognito past authorization, leaving only the unverified identity refused.
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-deny-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id is not '<region>_<alnum>' (length {len(pool_id)})"
    )

    address = f"success+{ctx.unique_name('sim2real-xsvc').lower()}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=address)))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"
    with_identity = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}

    def attach():
        return idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration=with_identity)

    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )
    allowing = json.dumps(_document(ctx, identity_arn, deny=False))
    denying = json.dumps(_document(ctx, identity_arn, deny=True))

    # Control: the Allow alone lets Cognito past authorization, to the unverified identity.
    ses.put_identity_policy(Identity=address, PolicyName=_POLICY_NAME, Policy=allowing)
    got = _settled_refusal(ctx, attach, lambda g: g != _POLICY_REFUSED,
                           "the pool under the Allow alone")
    assert got == unverified, f"the identity whose policy only allows Cognito was answered {got!r}"

    # Replace the policy under the same name with the Allow plus an explicit Deny.
    ses.put_identity_policy(Identity=address, PolicyName=_POLICY_NAME, Policy=denying)
    names = ses.list_identity_policies(Identity=address)["PolicyNames"]
    assert names == [_POLICY_NAME], f"replacing the policy left the identity with {names!r}"
    stored = ses.get_identity_policies(Identity=address, PolicyNames=[_POLICY_NAME])["Policies"]
    effects = sorted(s["Effect"] for s in json.loads(stored[_POLICY_NAME])["Statement"])
    assert effects == ["Allow", "Deny"], f"SES stored statements with effects {effects!r}"
    got = _settled_refusal(ctx, attach, lambda g: g == _POLICY_REFUSED,
                           "the pool once the Deny was added")
    assert got == _POLICY_REFUSED, f"an identity whose policy denies Cognito was answered {got!r}"
    sender = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]
    assert sender.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in sender, (
        f"the refused change left the pool sending with {sender.get('EmailSendingAccount')!r}, "
        f"SourceArn present={'SourceArn' in sender}"
    )

    # Restore the Allow alone: the identical call moves on to the verification refusal again.
    ses.put_identity_policy(Identity=address, PolicyName=_POLICY_NAME, Policy=allowing)
    got = _settled_refusal(ctx, attach, lambda g: g != _POLICY_REFUSED,
                           "the pool once the Deny was removed")
    assert got == unverified, f"the identity with the Deny removed was answered {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
