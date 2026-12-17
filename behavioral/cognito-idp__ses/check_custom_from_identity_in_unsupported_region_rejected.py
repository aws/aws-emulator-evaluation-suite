"""custom-from-identity-in-unsupported-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-from-identity-in-unsupported-region-rejected"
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


def _pool_id_shape(ctx) -> str:
    """The pattern of a user pool Id in this Region."""
    return rf"{re.escape(ctx.region)}_[0-9A-Za-z]+"


def _sender(idp, pool_id: str) -> dict:
    """The pool's EmailConfiguration on a fresh DescribeUserPool."""
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["EmailConfiguration"]


# Refusal naming the SES Regions a user pool in this Region may use as its SourceArn Region.
_WRONG_REGION_PREFIX = (
    "Invalid EmailConfiguration.SourceArn. Provided SourceArn must be in one of the "
    "following SES regions: "
)

# A fixed SES Region is needed because the ARN must name a Region other than the pool's own and
# no API lists a pool's permitted SES Regions; this one is only the in-Region choice of pools in
# it, so no pool elsewhere lists it. It appears only in refused requests.
_ELSEWHERE = "ap-northeast-3"


def _region_refusal(ctx, got: tuple[str, str], what: str) -> None:
    """Assert ``got`` is the wrong-Region refusal, listing this Region and not ``_ELSEWHERE``."""
    listed = re.findall(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", got[1])
    expected = ("InvalidParameterException", f"{_WRONG_REGION_PREFIX}{', '.join(listed)}.")
    assert got == expected, f"{what} answered {got!r}"
    assert ctx.region in listed and _ELSEWHERE not in listed, (
        f"{what} listed SES Regions {listed!r}, expected {ctx.region} and not {_ELSEWHERE}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On UpdateUserPool and CreateUserPool, a SourceArn in an SES Region the pool does not support
    is refused naming the Regions it allows, while the authorized in-Region identity fails only
    verification; the updated pool is unchanged and no refused create leaves a pool behind.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html
    """
    assert ctx.region != _ELSEWHERE, f"the foreign SES Region must differ from {ctx.region}"
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    tag = ctx.unique_name("sim2real-xsvc-region-").lower()
    address = f"success+{tag}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=address)))
    local_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{address}"
    foreign_arn = f"arn:aws:ses:{_ELSEWHERE}:{ctx.account}:identity/{address}"

    ses.put_identity_policy(
        Identity=address,
        PolicyName="cognito-sender",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "email.cognito-idp.amazonaws.com"},
                "Action": ["SES:SendEmail", "SES:SendRawEmail"],
                "Resource": local_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )
    assert ses.list_identity_policies(Identity=address)["PolicyNames"] == ["cognito-sender"], (
        "the identity does not list the sending authorization policy just put"
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-region-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(_pool_id_shape(ctx), pool_id), (
        f"CreateUserPool returned an Id of {len(pool_id)} characters, not <region>_<suffix>"
    )

    def switch(arn: str):
        return lambda: idp.update_user_pool(
            UserPoolId=pool_id,
            EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": arn},
        )

    # Legal neighbour: the in-Region identity gets past the Region and the policy checks and is
    # refused only for its pending verification. The policy may take a moment to reach Cognito.
    unverified = (
        "InvalidParameterException",
        "Cognito received the following error from Amazon SES when attempting to send email: "
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {local_arn}",
    )
    deadline = time.monotonic() + _SETTLE_S
    got = _refused(switch(local_arn))
    for _ in range(10):
        if got != ("InvalidEmailRoleAccessPolicyException",
                   "Cognito is not allowed to use your email identity"):
            break
        if time.monotonic() > deadline:
            break
        time.sleep(2.0)
        got = _refused(switch(local_arn))
    assert got == unverified, f"the in-Region authorized identity answered {got!r}"

    _region_refusal(ctx, _refused(switch(foreign_arn)), f"updating to a SourceArn in {_ELSEWHERE}")

    sender = _sender(idp, pool_id)
    assert sender.get("EmailSendingAccount") == "COGNITO_DEFAULT" and "SourceArn" not in sender, (
        f"after the refused switches the pool reads back {sender!r}"
    )

    # The same rule holds when the pool is created with a SourceArn: the in-Region identity is
    # refused only for its pending verification, the other Region's for its Region; no pool is made.
    def create_with(arn: str) -> tuple[tuple[str, str], list[str]]:
        name = ctx.unique_name("sim2real-xsvc-region-")
        try:
            made_id = idp.create_user_pool(
                PoolName=name,
                EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": arn},
                UserPoolTags={"sim2real": CHECK},
            )["UserPool"]["Id"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=made_id),
                                     "ResourceNotFoundException"))
            shaped = bool(re.fullmatch(_pool_id_shape(ctx), made_id))
            raise AssertionError(
                f"creating a pool with SourceArn {arn} succeeded (Id shaped <region>_<suffix>: "
                f"{shaped})"
            )
        made = [p["Id"] for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60)
                for p in page["UserPools"] if p["Name"] == name]
        for stray in made:
            ctx.on_cleanup(_teardown(lambda sid=stray: idp.delete_user_pool(UserPoolId=sid),
                                     "ResourceNotFoundException"))
        return got, made

    got, made = create_with(local_arn)
    assert got == unverified, f"creating a pool with the in-Region identity answered {got!r}"
    assert made == [], f"the refused in-Region create left {len(made)} pool(s) of its name"

    got, made = create_with(foreign_arn)
    _region_refusal(ctx, got, f"creating a pool with a SourceArn in {_ELSEWHERE}")
    assert made == [], f"the refused create left {len(made)} pool(s) of its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
