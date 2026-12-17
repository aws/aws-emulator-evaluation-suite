"""access-grant-get-reflects-every-member-create-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-grant-get-reflects-every-member-create-set"
GROUP = "relation"
SERVICES = ["s3control"]

_SUBPREFIX = "ledgers/2026/*"
_GONE = "The specified access grant does not exist"
_ID_SHAPE = re.compile(r"[a-zA-Z0-9-]{1,64}")
_GRANT_ARN_SHAPE = re.compile(r"arn:([a-z-]+):s3:[a-z0-9-]+:\d{12}:access-grants/default/grant/[a-zA-Z0-9-]+")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _guarded(undo, *gone_codes: str):
    """A cleanup that treats only the resource's own not-found codes as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, name: str, trust_principal: dict, actions: list | None, bucket: str):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": trust_principal,
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"]
            if "Service" in trust_principal else "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "access-grant-relation"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _drop_role(iam, name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    if actions:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="grant-location-data",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": actions,
                    "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
                }],
            }),
        )
    return arn


def _register_location(s3c, account: str, scope: str, role_arn: str) -> str:
    """A just-created role can be refused until IAM propagates it; bounded retry with backoff."""
    delay = 1.0
    for attempt in range(10):
        try:
            return s3c.create_access_grants_location(
                AccountId=account,
                LocationScope=scope,
                IAMRoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": "access-grant-relation"}],
            )["AccessGrantsLocationId"]
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            if status >= 500 or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _poll(read, settled, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:s3-access-grants-instance",
)
def run(ctx) -> None:
    """GetAccessGrant returns the grantee, permission, location id and subprefix CreateAccessGrant
    set, with a grant scope of the location scope plus that subprefix, and the grant lists and tags.
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    iam = ctx.client("iam")
    account = ctx.account
    bucket = ctx.unique_name("sim2real-agrel-").lower()

    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region whose buckets take no LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_guarded(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "access-grant-relation"}]}
    )

    location_role = _make_role(
        ctx, iam, ctx.unique_name("sim2real-agrel-loc-"),
        {"Service": "access-grants.s3.amazonaws.com"},
        ["s3:GetObject", "s3:PutObject", "s3:ListBucket"], bucket,
    )
    grantee_arn = _make_role(
        ctx, iam, ctx.unique_name("sim2real-agrel-reader-"),
        {"AWS": f"arn:{location_role.split(':')[1]}:iam::{account}:root"}, None, bucket,
    )

    # One Access Grants instance per account and Region: adopt it when present, and delete it
    # afterwards only when this check created it.
    try:
        s3c.get_access_grants_instance(AccountId=account)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessGrantsInstanceNotExistsError":
            raise
        s3c.create_access_grants_instance(
            AccountId=account, Tags=[{"Key": "sim2real", "Value": "access-grant-relation"}]
        )
        ctx.on_cleanup(_guarded(
            lambda: s3c.delete_access_grants_instance(AccountId=account),
            "AccessGrantsInstanceNotExistsError",
        ))

    scope = f"s3://{bucket}/"
    location_id = _register_location(s3c, account, scope, location_role)
    assert _ID_SHAPE.fullmatch(location_id), (
        f"CreateAccessGrantsLocation returned an id outside 1-64 of [a-zA-Z0-9-]: {len(location_id)} chars"
    )
    ctx.on_cleanup(_guarded(
        lambda: s3c.delete_access_grants_location(
            AccountId=account, AccessGrantsLocationId=location_id
        ),
        "NoSuchAccessGrantsLocationError",
    ))

    grantee = {"GranteeType": "IAM", "GranteeIdentifier": grantee_arn}
    created = s3c.create_access_grant(
        AccountId=account,
        AccessGrantsLocationId=location_id,
        AccessGrantsLocationConfiguration={"S3SubPrefix": _SUBPREFIX},
        Grantee=grantee,
        Permission="READWRITE",
        Tags=[{"Key": "sim2real", "Value": "access-grant-relation"}],
    )
    grant_id = created["AccessGrantId"]
    ctx.on_cleanup(_guarded(
        lambda: s3c.delete_access_grant(AccountId=account, AccessGrantId=grant_id),
        "NoSuchAccessGrantError",
    ))
    assert _ID_SHAPE.fullmatch(grant_id), (
        f"CreateAccessGrant returned an id outside 1-64 of [a-zA-Z0-9-]: {len(grant_id)} chars"
    )
    arn_shape = _GRANT_ARN_SHAPE.fullmatch(created["AccessGrantArn"])
    assert arn_shape, (
        f"CreateAccessGrant returned an ARN off the grant shape: {created['AccessGrantArn'].split(':')[5:]!r}"
    )
    partition = arn_shape.group(1)

    got = s3c.get_access_grant(AccountId=account, AccessGrantId=grant_id)
    assert got["AccessGrantId"] == grant_id and got["AccessGrantArn"] == created["AccessGrantArn"], (
        f"GetAccessGrant named the grant by a different id or ARN shape: "
        f"{len(got.get('AccessGrantId', ''))}-char id, ARN equal {got.get('AccessGrantArn') == created['AccessGrantArn']}"
    )
    assert got["AccessGrantArn"] == (
        f"arn:{partition}:s3:{ctx.region}:{account}:access-grants/default/grant/{grant_id}"
    ), f"the grant ARN does not follow the instance and grant id: shape {got['AccessGrantArn'].split(':')[5:]!r}"
    assert got["Grantee"] == grantee, f"the grantee read back as type {got['Grantee'].get('GranteeType')!r}"
    assert got["Permission"] == "READWRITE", f"Permission read back as {got['Permission']!r}"
    assert got["AccessGrantsLocationId"] == location_id, "the grant names a different location"
    assert got["AccessGrantsLocationConfiguration"] == {"S3SubPrefix": _SUBPREFIX}, (
        f"the location configuration read back as {got['AccessGrantsLocationConfiguration']!r}"
    )
    assert got["GrantScope"] == f"{scope}{_SUBPREFIX}", (
        f"GrantScope is {got['GrantScope']!r}, expected the location scope followed by the subprefix"
    )
    assert "ApplicationArn" not in got, f"a grant created without an application has {got['ApplicationArn']!r}"

    def _listed():
        rows = []
        token = None
        while True:
            args = {
                "AccountId": account,
                "GranteeType": "IAM",
                "GranteeIdentifier": grantee_arn,
            }
            if token:
                args["NextToken"] = token
            page = s3c.list_access_grants(**args)
            rows.extend(page.get("AccessGrantsList", []))
            token = page.get("NextToken")
            if not token:
                return [r for r in rows if r["AccessGrantId"] == grant_id]

    listed = _poll(_listed, lambda rows: len(rows) == 1, "ListAccessGrants for the grantee")[0]
    assert (listed["Permission"], listed["GrantScope"], listed["AccessGrantsLocationId"]) == (
        "READWRITE", f"{scope}{_SUBPREFIX}", location_id
    ), f"ListAccessGrants disagrees with GetAccessGrant: {listed['Permission']!r}, {listed['GrantScope']!r}"

    tag_set = s3c.list_tags_for_resource(AccountId=account, ResourceArn=created["AccessGrantArn"])["Tags"]
    assert {t["Key"]: t["Value"] for t in tag_set} == {"sim2real": "access-grant-relation"}, (
        f"the grant's tags read back as {tag_set!r}"
    )

    s3c.delete_access_grant(AccountId=account, AccessGrantId=grant_id)
    gone = _refusal(lambda: s3c.get_access_grant(AccountId=account, AccessGrantId=grant_id))
    assert gone == ("NoSuchAccessGrantError", _GONE), f"reading the deleted grant answered {gone!r}"
    again = _refusal(lambda: s3c.delete_access_grant(AccountId=account, AccessGrantId=grant_id))
    assert again == ("NoSuchAccessGrantError", _GONE), f"deleting the deleted grant again answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
