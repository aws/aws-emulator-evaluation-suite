"""list-caller-access-grants-scope-without-s3-scheme-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-caller-access-grants-scope-without-s3-scheme-rejected"
GROUP = "access-grants"
SERVICES = ["s3control"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "access-grants.s3.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:SetContext"],
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _caller_grants(s3c, account: str, **filters) -> list:
    """Every ListCallerAccessGrants entry for ``filters``, across all pages."""
    entries, token = [], None
    while True:
        kwargs = dict(AccountId=account, **filters)
        if token:
            kwargs["NextToken"] = token
        page = s3c.list_caller_access_grants(**kwargs)
        entries.extend(page.get("CallerAccessGrantsList", []))
        token = page.get("NextToken")
        if not token:
            return entries


def _poll(read, want, ctx, what: str):
    """Re-read until ``read()`` equals ``want``; raise quoting the last read when time runs out."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)


def _instance(ctx, s3c, account: str) -> None:
    """Use the Region's one Access Grants instance, creating it (and its delete) only when absent."""
    try:
        s3c.get_access_grants_instance(AccountId=account)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessGrantsInstanceNotExistsError":
            raise
    s3c.create_access_grants_instance(
        AccountId=account, Tags=[{"Key": "sim2real", "Value": "caller-grants"}]
    )
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_grants_instance(AccountId=account),
        "AccessGrantsInstanceNotExistsError",
    ))


def _location(s3c, account: str, scope: str, role_arn: str) -> str:
    """CreateAccessGrantsLocation, retried a bounded number of times while the new role propagates."""
    for attempt in range(10):
        try:
            return s3c.create_access_grants_location(
                AccountId=account, LocationScope=scope, IAMRoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": "caller-grants"}],
            )["AccessGrantsLocationId"]
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            if status >= 500 or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _error(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data",
      "resource:account-singleton:s3-access-grants-instance")
def run(ctx) -> None:
    """ListCallerAccessGrants refuses a GrantScope that does not start with s3://, while the same
    path with the s3:// scheme lists the caller's grant.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_ListCallerAccessGrants.html
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    iam = ctx.client("iam")
    ident = ctx.client("sts").get_caller_identity()
    account, caller = ident["Account"], ident["Arn"]
    assert re.fullmatch(r"\d{12}", account), f"caller account has shape {len(account)} chars"

    bucket = ctx.unique_name("sim2real-cags-")
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "cags"}]})

    role = ctx.unique_name("sim2real-cags-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "cags"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[a-z-]+:iam::{account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN not of the role form for {role!r}"
    )
    iam.put_role_policy(
        RoleName=role, PolicyName="bucket-read",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-read"), "NoSuchEntity"
    ))

    _instance(ctx, s3c, account)
    location_id = _location(s3c, account, f"s3://{bucket}/", role_arn)
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_grants_location(
            AccountId=account, AccessGrantsLocationId=location_id),
        "NoSuchAccessGrantsLocationError",
    ))
    assert re.fullmatch(r"[a-zA-Z0-9\-]+", location_id), (
        "CreateAccessGrantsLocation returned an AccessGrantsLocationId of unexpected shape"
    )
    made = s3c.create_access_grant(
        AccountId=account, AccessGrantsLocationId=location_id,
        AccessGrantsLocationConfiguration={"S3SubPrefix": "logs/*"},
        Grantee={"GranteeType": "IAM", "GranteeIdentifier": caller},
        Permission="READ", Tags=[{"Key": "sim2real", "Value": "cags"}],
    )
    ctx.on_cleanup(_teardown(
        lambda gid=made["AccessGrantId"]: s3c.delete_access_grant(
            AccountId=account, AccessGrantId=gid),
        "NoSuchAccessGrantError",
    ))
    assert re.fullmatch(r"[a-zA-Z0-9\-]+", made["AccessGrantId"]), (
        "CreateAccessGrant returned an AccessGrantId of unexpected shape"
    )
    want = {("READ", f"s3://{bucket}/logs/*")}

    def listed(scope: str) -> set:
        return {
            (e.get("Permission"), e.get("GrantScope"))
            for e in _caller_grants(s3c, account, GrantScope=scope)
        }

    _poll(lambda: listed(f"s3://{bucket}/logs/"), want, ctx, "caller grants with the s3:// scope")

    got = _error(lambda: s3c.list_caller_access_grants(
        AccountId=account, GrantScope=f"{bucket}/logs/"))
    assert got == ("InvalidRequest", "Invalid grant scope in the request"), (
        f"a scope without s3:// was refused with {got!r}"
    )

    after = listed(f"s3://{bucket}/logs/")
    assert after == want, f"after the refusal the s3:// scope listed {sorted(map(str, after))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
