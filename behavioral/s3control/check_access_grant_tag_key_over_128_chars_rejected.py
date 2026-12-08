"""access-grant-tag-key-over-128-chars-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'access-grant-tag-key-over-128-chars-rejected'
GROUP = 'access-grants'
SERVICES = ['s3control']

_KEY_AT_LIMIT = "limitkey-" + "q" * 119
_KEY_OVER_LIMIT = _KEY_AT_LIMIT + "q"
_ID_PATTERN = re.compile(r"^[a-zA-Z0-9-]{1,64}$")
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "access-grants.s3.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:SetContext"],
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _instance_owned(ctx, s3c) -> None:
    """Create the Region's Access Grants instance only when absent, and delete only that one."""
    try:
        s3c.get_access_grants_instance(AccountId=ctx.account)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessGrantsInstanceNotExistsError":
            raise
    account = ctx.account
    s3c.create_access_grants_instance(
        AccountId=account, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_grants_instance(AccountId=account),
        "AccessGrantsInstanceNotExistsError",
    ))


def _register_location(s3c, account: str, scope: str, role_arn: str) -> str:
    """Register ``scope``, retrying with backoff while a new role is not yet usable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return s3c.create_access_grants_location(
                AccountId=account, LocationScope=scope, IAMRoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["AccessGrantsLocationId"]
        except ClientError as exc:
            # A just-created role reads as invalid until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidIamRole" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _grants_in_scope(s3c, account: str, scope: str) -> list[dict]:
    grants, token = [], None
    while True:
        kw = {"AccountId": account, "GrantScope": scope}
        if token:
            kw["NextToken"] = token
        page = s3c.list_access_grants(**kw)
        grants.extend(page.get("AccessGrantsList", []))
        token = page.get("NextToken")
        if not token:
            return grants


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:s3-access-grants-instance")
def run(ctx) -> None:
    """CreateAccessGrant refuses a 129-character tag key and creates no grant, while the same
    request with a 128-character key succeeds and the grant carries that full key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_CreateAccessGrant.html
    """
    s3c = ctx.client("s3control")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    _instance_owned(ctx, s3c)

    bucket = ctx.unique_name("sim2real-behav-agtag-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-agtag-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN was {role_arn!r}"

    location_id = _register_location(s3c, ctx.account, f"s3://{bucket}/", role_arn)
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_grants_location(
            AccountId=ctx.account, AccessGrantsLocationId=location_id),
        "NoSuchAccessGrantsLocationError",
    ))
    assert _ID_PATTERN.match(location_id), f"location id {location_id!r} breaks its model pattern"

    def grant(key: str) -> dict:
        return s3c.create_access_grant(
            AccountId=ctx.account,
            AccessGrantsLocationId=location_id,
            AccessGrantsLocationConfiguration={"S3SubPrefix": "reports/*"},
            Grantee={"GranteeType": "IAM", "GranteeIdentifier": role_arn},
            Permission="READWRITE",
            Tags=[{"Key": key, "Value": "bound"}],
        )

    got = _refusal(lambda: grant(_KEY_OVER_LIMIT))
    assert got == ("InvalidRequest", "Invalid Request"), (
        f"a 129-character tag key was refused with {got!r}, "
        "expected ('InvalidRequest', 'Invalid Request')"
    )
    scope = f"s3://{bucket}/reports/*"
    left = _grants_in_scope(s3c, ctx.account, scope)
    assert left == [], f"the refused request left grants in {scope}: {left!r}"

    made = grant(_KEY_AT_LIMIT)
    grant_id = made["AccessGrantId"]
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_grant(AccountId=ctx.account, AccessGrantId=grant_id),
        "NoSuchAccessGrantError",
    ))
    assert _ID_PATTERN.match(grant_id), f"grant id {grant_id!r} breaks its model pattern"
    grant_arn = made["AccessGrantArn"]
    want_arn = f"arn:aws:s3:{ctx.region}:{ctx.account}:access-grants/default/grant/{grant_id}"
    assert grant_arn == want_arn, f"grant ARN has shape {grant_arn.split(':')[5:]!r}"
    assert made["GrantScope"] == scope, f"grant scope was {made['GrantScope']!r}, expected {scope!r}"

    stored = s3c.list_tags_for_resource(AccountId=ctx.account, ResourceArn=grant_arn)["Tags"]
    assert stored == [{"Key": _KEY_AT_LIMIT, "Value": "bound"}], (
        f"the grant's tags read back as {[(len(t['Key']), t['Value']) for t in stored]!r}, "
        "expected one 128-character key with value 'bound'"
    )

    listed = [g["AccessGrantId"] for g in _grants_in_scope(s3c, ctx.account, scope)]
    assert listed == [grant_id], f"{scope} lists {len(listed)} grant(s), expected only the one made"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
