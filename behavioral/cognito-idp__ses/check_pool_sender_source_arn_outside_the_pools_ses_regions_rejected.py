"""pool-sender-source-arn-outside-the-pools-ses-regions-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-sender-source-arn-outside-the-pools-ses-regions-rejected"
GROUP = "email-sender"
SERVICES = ["cognito-idp", "ses"]

# In-Region-only SES Regions: no user pool in another Region may send from them.
_IN_REGION_ONLY_SES = ("sa-east-1", "ca-central-1")
_REGION_REFUSAL = re.compile(
    r"Invalid EmailConfiguration\.SourceArn\. Provided SourceArn must be in one of the "
    r"following SES regions: ([a-z0-9-]+(?:, [a-z0-9-]+)*)\."
)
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


def _email_config(idp, pool_id: str) -> dict:
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("EmailConfiguration", {})


def _pool_ids_named(idp, name: str) -> list[str]:
    ids = []
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        ids += [p["Id"] for p in page["UserPools"] if p["Name"] == name]
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user pool sends only from SES identities in the SES Regions its own Region supports: an
    identity ARN in another Region, or with a wildcard Region, is refused before SES is consulted,
    naming the supported Regions, each of which (its own among them) passes on to SES authorization.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")
    foreign = next(r for r in _IN_REGION_ONLY_SES if r != ctx.region)

    sender = f"success+{secrets.token_hex(5)}@simulator.amazonses.com"
    ses.verify_email_identity(EmailAddress=sender)
    ctx.on_cleanup(_teardown(lambda: ses.delete_identity(Identity=sender)))
    status = ses.get_identity_verification_attributes(Identities=[sender])["VerificationAttributes"]
    assert sender in status, f"SES does not list the identity it was asked to verify: {status!r}"

    def arn_in(region: str) -> str:
        return f"arn:aws:ses:{region}:{ctx.account}:identity/{sender}"

    # Positive control: the default sender with no SourceArn is accepted.
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-sesregion-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned a pool id of an unexpected form: {pool_id!r}"
    )
    config = _email_config(idp, pool_id)
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"the control pool reads back the email configuration {config!r}"
    )

    refusals = {}
    for label, arn in (("foreign Region", arn_in(foreign)), ("wildcard Region", arn_in("*"))):
        refusals[label] = _refused(
            lambda a=arn: idp.update_user_pool(
                UserPoolId=pool_id,
                EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": a},
            )
        )
    region_refusal = refusals["foreign Region"]
    assert refusals["wildcard Region"] == region_refusal, (
        f"the foreign-Region and wildcard-Region SourceArns were refused differently: {refusals!r}"
    )
    assert region_refusal[0] == "InvalidParameterException", f"a foreign-Region SourceArn answered {region_refusal!r}"
    listed = _REGION_REFUSAL.fullmatch(region_refusal[1])
    assert listed, f"the Region refusal does not name the supported SES Regions: {region_refusal[1]!r}"
    allowed = listed.group(1).split(", ")
    assert ctx.region in allowed and foreign not in allowed, (
        f"the Region refusal lists {allowed!r} for a pool in {ctx.region!r}"
    )
    assert len(set(allowed)) == len(allowed), f"the Region refusal repeats a Region: {allowed!r}"

    # Each listed Region passes the Region gate and reaches the identity's own authorization,
    # which no sending policy grants: the in-Region identity and the absent remote ones alike.
    for region in allowed:
        got = _refused(
            lambda r=region: idp.update_user_pool(
                UserPoolId=pool_id,
                EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "SourceArn": arn_in(r)},
            )
        )
        assert got == _NOT_ALLOWED, f"a SourceArn in listed Region {region!r} answered {got!r}"

    config = _email_config(idp, pool_id)
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"after the refused updates the pool reads back {config!r}"
    )

    refused_name = ctx.unique_name("sim2real-xsvc-sesregion-no-")
    got = _refused(
        lambda: idp.create_user_pool(
            PoolName=refused_name,
            EmailConfiguration={
                "EmailSendingAccount": "COGNITO_DEFAULT",
                "SourceArn": arn_in(foreign),
            },
            UserPoolTags={"sim2real": CHECK},
        )
    )
    strays = _pool_ids_named(idp, refused_name)
    for stray in strays:
        ctx.on_cleanup(
            _teardown(lambda s=stray: idp.delete_user_pool(UserPoolId=s), "ResourceNotFoundException")
        )
    assert got == region_refusal, f"creating a pool on a foreign-Region SourceArn answered {got!r}"
    assert strays == [], f"the refused create left {len(strays)} pool(s) of that name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
