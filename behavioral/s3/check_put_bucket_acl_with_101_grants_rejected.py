"""put-bucket-acl-with-101-grants-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-acl-with-101-grants-rejected"
GROUP = "bucket-acl"
SERVICES = ["s3"]

#: Grants one ACL may hold, per the ACL overview.
_CEILING = 100
#: Bucket permissions, rotated across the grants.
_BUCKET_PERMS = ("READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL")
_EXPECTED = (
    "MalformedACLError",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _drop_bucket(s3, name: str) -> None:
    """Delete the empty bucket ``name``; NoSuchBucket is the only answer meaning it is gone."""
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rejection(send):
    """``(code, message)`` from the ClientError ``send`` raises; success is an AssertionError."""
    try:
        reply = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the oversized bucket ACL was accepted: {reply!r}")


def _acl(owner: str, n: int) -> dict:
    """An AccessControlPolicy granting the owning canonical user ``n`` times."""
    return {
        "Owner": {"ID": owner},
        "Grants": [
            {"Grantee": {"Type": "CanonicalUser", "ID": owner},
             "Permission": _BUCKET_PERMS[i % len(_BUCKET_PERMS)]}
            for i in range(n)
        ],
    }


def _by_permission(grants: list) -> dict:
    out: dict = {}
    for grant in grants:
        out[grant["Permission"]] = out.get(grant["Permission"], 0) + 1
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket ACL is capped at 100 grants: a 100-grant PutBucketAcl is stored whole, and a
    101-grant one is refused without replacing the stored ACL.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-bacl-cap-")
    create = {"Bucket": name, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda n=name: _drop_bucket(s3, n))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    owner = s3.get_bucket_acl(Bucket=name)["Owner"]["ID"]

    full = _acl(owner, _CEILING)
    s3.put_bucket_acl(Bucket=name, AccessControlPolicy=full)
    held = s3.get_bucket_acl(Bucket=name)["Grants"]
    assert len(held) == _CEILING, f"a {_CEILING}-grant bucket ACL read back {len(held)} grants"
    assert _by_permission(held) == _by_permission(full["Grants"]), (
        f"grants per permission read back as {_by_permission(held)!r}, sent "
        f"{_by_permission(full['Grants'])!r}"
    )

    got = _rejection(lambda: s3.put_bucket_acl(
        Bucket=name, AccessControlPolicy=_acl(owner, _CEILING + 1)))
    assert got == _EXPECTED, f"{_CEILING + 1} grants: expected {_EXPECTED!r}, got {got!r}"

    later = s3.get_bucket_acl(Bucket=name)["Grants"]
    assert _by_permission(later) == _by_permission(held), (
        f"the refused ACL changed the bucket's grants to {_by_permission(later)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
