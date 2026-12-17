"""identity-policy-scoped-to-another-user-pool-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-policy-scoped-to-another-user-pool-rejected"
GROUP = "email"
SERVICES = ["cognito-idp", "ses"]

# How long a sending authorization policy change may take to reach Cognito.
_SETTLE_S = 40.0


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


def _new_pool(ctx, idp, label: str) -> tuple[str, str]:
    """A default-sender user pool of this check, as (id, arn), deleted at the end."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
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
    return pool_id, pool_arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SES sending authorization policy whose aws:SourceArn names one user pool lets only that
    pool use the identity as its FROM address; a second pool in the account is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    tag = ctx.unique_name("sim2real-xsvc-scope-").lower()
    address = f"success+{tag}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=address)))
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"

    trusted_id, trusted_arn = _new_pool(ctx, idp, "trusted")
    other_id, other_arn = _new_pool(ctx, idp, "other")
    assert trusted_arn != other_arn, "two created pools report the same ARN"

    ses.put_identity_policy(
        Identity=address,
        PolicyName="one-pool-only",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
                "Action": ["SES:SendEmail", "SES:SendRawEmail"],
                "Resource": identity_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                              "ArnEquals": {"aws:SourceArn": trusted_arn}},
            }],
        }),
    )

    def switch(pool_id: str):
        return lambda: idp.update_user_pool(
            UserPoolId=pool_id,
            EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn},
        )

    unauthorized = ("InvalidEmailRoleAccessPolicyException",
                    "Cognito is not allowed to use your email identity")
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )

    # Control: the pool the policy names gets past authorization (only verification is left);
    # the policy may take a moment to reach Cognito.
    deadline = time.monotonic() + _SETTLE_S
    got = _refused(switch(trusted_id))
    for _ in range(10):
        if got != unauthorized or time.monotonic() > deadline:
            break
        time.sleep(2.0)
        got = _refused(switch(trusted_id))
    assert got == unverified, f"the pool the policy names answered {got!r}"

    got = _refused(switch(other_id))
    assert got == unauthorized, f"a pool the policy does not name answered {got!r}"

    for pool_id in (trusted_id, other_id):
        sender = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]
        assert sender.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in sender, (
            f"a pool whose switch was refused reads back {sender!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
