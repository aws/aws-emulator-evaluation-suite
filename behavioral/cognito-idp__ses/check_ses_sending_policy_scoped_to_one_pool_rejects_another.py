"""ses-sending-policy-scoped-to-one-pool-rejects-another."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ses-sending-policy-scoped-to-one-pool-rejects-another"
GROUP = "email"
SERVICES = ["cognito-idp", "ses"]

_POLICY_REFUSED = ("InvalidEmailRoleAccessPolicyException", "Cognito is not allowed to use your email identity")
_POLICY_NAME = "cognito-pool-sender"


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


def _cap(ctx, want_s: float) -> float:
    """A poll deadline of ``want_s`` seconds, kept inside what the runner leaves this check."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _refusal_until(ctx, fn, settled, what: str) -> tuple[str, str]:
    """Poll ``fn``'s refusal until ``settled(refusal)``; an SES policy change reaches Cognito late."""
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while True:
        got = _refusal(fn)
        if settled(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still answered {got!r} when the wait ran out")
        time.sleep(2)


def _sender(idp, pool_id: str) -> dict:
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]


def _pool_policy(ctx, identity_arn: str, pool_arn: str) -> str:
    """A sending-authorization policy letting Cognito send for exactly one user pool."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OnePoolOnly",
            "Effect": "Allow",
            "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
            "Action": ["ses:SendEmail", "ses:SendRawEmail"],
            "Resource": identity_arn,
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": pool_arn},
            },
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SES identity policy whose aws:SourceArn names one user pool lets only that pool's
    sender past the authorization check; another pool is refused, and deleting the policy
    refuses the named pool too, until a policy naming the other pool admits it instead.
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    address = f"success+{ctx.unique_name('sim2real-xsvc').lower()}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=address)))
    deadline = time.monotonic() + _cap(ctx, 30.0)
    while True:
        attrs = ses.get_identity_verification_attributes(Identities=[address])
        status = attrs["VerificationAttributes"].get(address)
        if status is not None or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert status == {"VerificationStatus": "Pending"}, (
        f"a just-requested address identity reads {status!r}, expected Pending"
    )
    identity_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {identity_arn}",
    )
    with_identity = {"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": identity_arn}

    pools = {}
    for label in ("named", "other"):
        pool_id = idp.create_user_pool(
            PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
            EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
            UserPoolTags={"sim2real": CHECK},
        )["UserPool"]["Id"]
        ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
            f"the {label} pool id is not '<region>_<alnum>' (length {len(pool_id)})"
        )
        pools[label] = pool_id
    assert pools["named"] != pools["other"], "the two pools were given the same id"
    named_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pools['named']}"
    other_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pools['other']}"

    ses.put_identity_policy(Identity=address, PolicyName=_POLICY_NAME,
                            Policy=_pool_policy(ctx, identity_arn, named_arn))
    stored = ses.get_identity_policies(Identity=address, PolicyNames=[_POLICY_NAME])["Policies"]
    condition = json.loads(stored[_POLICY_NAME])["Statement"][0]["Condition"]
    assert condition["ArnLike"]["aws:SourceArn"] == named_arn, (
        f"SES stored a SourceArn condition of {condition.get('ArnLike')!r}, not the named pool"
    )

    def attach(label: str):
        return lambda: idp.update_user_pool(UserPoolId=pools[label], EmailConfiguration=with_identity)

    # The named pool gets past authorization: what refuses it now is SES's verification state.
    got = _refusal_until(ctx, attach("named"), lambda g: g != _POLICY_REFUSED,
                         "the pool the policy names")
    assert got == unverified, f"the pool the policy names was answered {got!r}"

    got = _refusal(attach("other"))
    assert got == _POLICY_REFUSED, f"a pool the policy does not name was answered {got!r}"
    email = _sender(idp, pools["other"])
    assert email.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in email, (
        f"the refused pool now sends with {email.get('EmailSendingAccount')!r}, "
        f"SourceArn present={'SourceArn' in email}"
    )
    # The legal neighbour: the same update without the SES identity is accepted.
    idp.update_user_pool(UserPoolId=pools["other"],
                         EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"})
    assert _sender(idp, pools["other"]).get("EmailSendingAccount") == "COGNITO_DEFAULT", (
        "the pool did not keep Cognito's own sender after an update without an identity"
    )

    ses.delete_identity_policy(Identity=address, PolicyName=_POLICY_NAME)
    deadline = time.monotonic() + _cap(ctx, 30.0)
    while True:
        names = ses.list_identity_policies(Identity=address)["PolicyNames"]
        if not names or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert names == [], f"the identity still lists policies {names!r} after the delete"
    got = _refusal_until(ctx, attach("named"), lambda g: g == _POLICY_REFUSED,
                         "the named pool once the policy was deleted")
    assert got == _POLICY_REFUSED, f"the named pool without a policy was answered {got!r}"

    ses.put_identity_policy(Identity=address, PolicyName=_POLICY_NAME,
                            Policy=_pool_policy(ctx, identity_arn, other_arn))
    got = _refusal_until(ctx, attach("other"), lambda g: g != _POLICY_REFUSED,
                         "the pool the replacement policy names")
    assert got == unverified, f"the pool the replacement policy names was answered {got!r}"
    got = _refusal_until(ctx, attach("named"), lambda g: g == _POLICY_REFUSED,
                         "the pool the replacement policy dropped")
    assert got == _POLICY_REFUSED, f"the pool the replacement policy dropped was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
