"""cognito-sender-policy-scoped-to-sibling-pool-refused."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cognito-sender-policy-scoped-to-sibling-pool-refused"
GROUP = "sending-authorization"
SERVICES = ["cognito-idp", "ses"]

_GRANT = "pool-scoped-grant"
_POLICY_REFUSAL = "InvalidEmailRoleAccessPolicyException"
_NOT_ALLOWED = (_POLICY_REFUSAL, "Cognito is not allowed to use your email identity")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` meets; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)}")


def _grant_for(ctx, identity_arn: str, pool_arn: str) -> str:
    """Let Cognito send as the identity only for ``pool_arn`` in this account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CognitoForOnePool",
            "Effect": "Allow",
            "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
            "Action": ["SES:SendEmail", "SES:SendRawEmail"],
            "Resource": identity_arn,
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": pool_arn},
            },
        }],
    })


def _new_pool(ctx, idp, label: str) -> tuple[str, str]:
    """A pool on Cognito's own sender with no FROM identity; returns (id, arn)."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"a new pool id is not '<region>_<alphanumerics>': {len(pool_id)} chars"
    )
    pool_arn = pool["Arn"]
    wanted = rf"arn:[^:]+:cognito-idp:{re.escape(ctx.region)}:{ctx.account}:userpool/{pool_id}"
    assert re.fullmatch(wanted, pool_arn), "a new pool's ARN is not this account's userpool ARN"
    return pool_id, pool_arn


def _sender_arn(idp, pool_id: str):
    """The FROM identity the pool reads back with, or None."""
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"].get(
        "SourceArn"
    )


def _settled(ctx, attempt, done) -> tuple[str, str]:
    """Retry ``attempt`` until its refusal satisfies ``done``, since an identity policy change
    reaches Cognito eventually; returns the last refusal."""
    pause = 1.0
    for _ in range(10):
        got = _refused(attempt)
        left = ctx.time_left()
        if done(got) or (left is not None and left < 60):
            return got
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito sends as an SES identity only for the user pool its policy names in aws:SourceArn:
    a sibling pool is refused while the named pool passes, until the grant is re-pointed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-message-customizations.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    address = f"success+{secrets.token_hex(5)}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=address))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"
    sender = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}
    not_verified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )

    named_id, named_arn = _new_pool(ctx, idp, "named")
    sibling_id, sibling_arn = _new_pool(ctx, idp, "sibling")

    ses.put_identity_policy(
        Identity=address, PolicyName=_GRANT, Policy=_grant_for(ctx, identity_arn, named_arn)
    )
    stored = json.loads(ses.get_identity_policies(Identity=address, PolicyNames=[_GRANT])
                        ["Policies"][_GRANT])
    scoped = stored["Statement"][0]["Condition"]["ArnLike"]["aws:SourceArn"]
    assert scoped == named_arn, "the stored grant does not name the pool it was written for"

    # Control: the pool the grant names gets past authorization and stops only at verification.
    got = _settled(
        ctx,
        lambda: idp.update_user_pool(UserPoolId=named_id, EmailConfiguration=sender),
        lambda answer: answer[0] != _POLICY_REFUSAL,
    )
    assert got == not_verified, f"the pool the grant names was answered {got!r}"

    got = _refused(lambda: idp.update_user_pool(UserPoolId=sibling_id, EmailConfiguration=sender))
    assert got == _NOT_ALLOWED, f"a pool the grant does not name was answered {got!r}"

    # Re-point the grant at the sibling: the sibling passes authorization, the first pool no longer.
    ses.put_identity_policy(
        Identity=address, PolicyName=_GRANT, Policy=_grant_for(ctx, identity_arn, sibling_arn)
    )
    got = _settled(
        ctx,
        lambda: idp.update_user_pool(UserPoolId=sibling_id, EmailConfiguration=sender),
        lambda answer: answer[0] != _POLICY_REFUSAL,
    )
    assert got == not_verified, f"after re-pointing the grant the sibling pool was answered {got!r}"
    got = _settled(
        ctx,
        lambda: idp.update_user_pool(UserPoolId=named_id, EmailConfiguration=sender),
        lambda answer: answer[0] == _POLICY_REFUSAL,
    )
    assert got == _NOT_ALLOWED, f"the pool the grant no longer names was answered {got!r}"
    for pool_id in (named_id, sibling_id):
        assert _sender_arn(idp, pool_id) is None, "a refused update left a FROM identity on a pool"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
