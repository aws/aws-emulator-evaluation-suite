
"""s3-pab-ignore-public-acls-hides-the-stored-allusers-grant-from-acl-reads."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-ignore-public-acls-hides-the-stored-allusers-grant-from-acl-reads"
GROUP = "public-access-block-exposure"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Under IgnorePublicAcls, GetObjectAcl and GetBucketAcl omit a stored AllUsers READ grant;
    clearing IgnorePublicAcls shows the grant on both again without a rewrite."""
    s3 = ctx.client("s3")
    # ObjectWriter: under the BucketOwnerEnforced default, ACLs are disabled outright.
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-aclview-", ObjectOwnership="ObjectWriter")
    _put_pab(s3, bucket, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    s3.put_object(Bucket=bucket, Key="report.csv", Body=b"id,total\n1,10\n", ACL="public-read")
    s3.put_bucket_acl(Bucket=bucket, ACL="public-read")

    hidden_obj = _all_users_permissions(s3.get_object_acl(Bucket=bucket, Key="report.csv"))
    hidden_bkt = _all_users_permissions(s3.get_bucket_acl(Bucket=bucket))
    assert hidden_obj == [] and hidden_bkt == [], (
        f"while IgnorePublicAcls is True, neither ACL read may report the AllUsers grant; "
        f"GetObjectAcl reported {hidden_obj!r} and GetBucketAcl {hidden_bkt!r}"
    )

    _put_pab(s3, bucket, BlockPublicAcls=False, IgnorePublicAcls=False, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)
    shown = _poll(
        lambda: (_all_users_permissions(s3.get_object_acl(Bucket=bucket, Key="report.csv")),
                 _all_users_permissions(s3.get_bucket_acl(Bucket=bucket))),
        lambda v: v[0] and v[1], timeout_s=120.0,
        description="the AllUsers grant reappears once IgnorePublicAcls is cleared")
    assert shown == (["READ"], ["READ"]), (
        f"the grant was stored all along, so clearing IgnorePublicAcls must surface exactly AllUsers "
        f"READ on both the object and the bucket ACL; got {shown!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))



_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def _all_users_permissions(acl: dict) -> list[str]:
    """The permissions an ACL document grants to the AllUsers group, sorted."""
    return sorted(g["Permission"] for g in acl.get("Grants") or []
                  if (g.get("Grantee") or {}).get("URI") == _ALL_USERS)



def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll: return the first probe() result satisfying predicate, else fail loudly."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
