"""access-point-create-members-read-back-through-get-and-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-point-create-members-read-back-through-get-and-list"
GROUP = "representation"
SERVICES = ["s3control"]

# A mixed block: two settings on, two off, so a target that drops the member and reports the
# all-true default is told apart from one that stores what it was given.
_MIXED_BLOCK = {
    "BlockPublicAcls": False,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": False,
    "RestrictPublicBuckets": True,
}
_DEFAULT_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetAccessPoint returns the bucket, bucket owner, VPC binding and block settings
    CreateAccessPoint was given, ListAccessPoints the same bucket, owner, VPC binding, ARN and alias,
    while a sibling created without them reads the defaults.
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    ec2 = ctx.client("ec2")
    account = ctx.account
    bucket = ctx.unique_name("sim2real-apmem-").lower()
    shaped = ctx.unique_name("sim2real-apmem-vpc-").lower()
    plain = ctx.unique_name("sim2real-apmem-net-").lower()

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-apmem-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert isinstance(vpc_id, str) and re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"CreateVpc reported VpcId {vpc_id!r}, expected vpc- and 8 to 17 hex digits"
    )
    # The partition is read from the caller's own ARN rather than assumed.
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3c.create_access_point(
        AccountId=account, Name=shaped, Bucket=bucket, BucketAccountId=account,
        VpcConfiguration={"VpcId": vpc_id},
        PublicAccessBlockConfiguration=dict(_MIXED_BLOCK),
    )
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_point(AccountId=account, Name=shaped), "NoSuchAccessPoint"))
    s3c.create_access_point(AccountId=account, Name=plain, Bucket=bucket)
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_point(AccountId=account, Name=plain), "NoSuchAccessPoint"))

    got = s3c.get_access_point(AccountId=account, Name=shaped)
    seen = {k: got.get(k) for k in ("Name", "Bucket", "BucketAccountId", "NetworkOrigin",
                                    "VpcConfiguration", "PublicAccessBlockConfiguration")}
    want = {"Name": shaped, "Bucket": bucket, "BucketAccountId": account, "NetworkOrigin": "VPC",
            "VpcConfiguration": {"VpcId": vpc_id},
            "PublicAccessBlockConfiguration": _MIXED_BLOCK}
    assert seen == want, (
        f"GetAccessPoint on the configured access point read back {_masked(seen, account)!r}, "
        f"expected {_masked(want, account)!r}"
    )
    ap_arn = got.get("AccessPointArn")
    want_arn = f"arn:{partition}:s3:{ctx.region}:{account}:accesspoint/{shaped}"
    assert isinstance(ap_arn, str) and re.fullmatch(re.escape(want_arn), ap_arn), (
        f"GetAccessPoint reported AccessPointArn {_masked(ap_arn, account)}, expected "
        f"{_masked(want_arn, account)}"
    )
    alias = got.get("Alias")
    # An alias is the first 20 characters of the name, a hyphen, a generated lower-case suffix
    # and "-s3alias", no more than 63 characters in all.
    assert isinstance(alias, str) and len(alias) <= 63 and re.fullmatch(
        rf"{re.escape(shaped[:20])}-[a-z0-9]+-s3alias", alias), (
        f"GetAccessPoint reported Alias {alias!r}, expected <first 20 of the name>-<suffix>-s3alias")

    other = s3c.get_access_point(AccountId=account, Name=plain)
    assert other.get("NetworkOrigin") == "Internet", (
        f"an access point created without VpcConfiguration reported NetworkOrigin "
        f"{other.get('NetworkOrigin')!r}, expected 'Internet'"
    )
    assert "VpcConfiguration" not in other, (
        f"an access point created without VpcConfiguration reported "
        f"{other.get('VpcConfiguration')!r}"
    )
    assert other.get("PublicAccessBlockConfiguration") == _DEFAULT_BLOCK, (
        f"an access point created without block settings reported "
        f"{other.get('PublicAccessBlockConfiguration')!r}, expected all four on"
    )

    listed = _listed_until(ctx, s3c, account, bucket, {shaped, plain})
    assert set(listed) == {shaped, plain}, (
        f"ListAccessPoints scoped to the new bucket returned {sorted(listed)!r}, "
        f"expected exactly {sorted({shaped, plain})!r}"
    )
    entry = listed[shaped]
    listed_view = {k: entry.get(k) for k in ("Bucket", "BucketAccountId", "NetworkOrigin",
                                             "VpcConfiguration")}
    assert listed_view == {"Bucket": bucket, "BucketAccountId": account, "NetworkOrigin": "VPC",
                           "VpcConfiguration": {"VpcId": vpc_id}}, (
        f"ListAccessPoints described the configured access point as "
        f"{_masked(listed_view, account)!r}"
    )
    assert entry.get("AccessPointArn") == ap_arn, (
        "ListAccessPoints and GetAccessPoint named different ARNs for the same access point"
    )
    assert entry.get("Alias") == alias, (
        "ListAccessPoints and GetAccessPoint reported different aliases for the same access point"
    )
    assert listed[plain].get("NetworkOrigin") == "Internet", (
        f"ListAccessPoints reported NetworkOrigin {listed[plain].get('NetworkOrigin')!r} for the "
        "access point created without VpcConfiguration"
    )


# ===== helpers =====

def _masked(value, account):
    """``value`` as text with the account id replaced, for failure messages."""
    return repr(value).replace(account, "<account>")


def _listed_until(ctx, s3c, account, bucket, names):
    """Every access point listed for ``bucket``, by name, polled until ``names`` all appear."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        found = {}
        token = None
        while True:
            args = {"AccountId": account, "Bucket": bucket}
            if token:
                args["NextToken"] = token
            page = s3c.list_access_points(**args)
            for ap in page.get("AccessPointList", []):
                found[ap["Name"]] = ap
            token = page.get("NextToken")
            if not token:
                break
        if names <= set(found) or time.monotonic() > deadline:
            return found
        time.sleep(2)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
