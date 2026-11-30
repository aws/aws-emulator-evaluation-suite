"""s3-deleting-a-prefix-named-key-leaves-the-objects-under-it."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-deleting-a-prefix-named-key-leaves-the-objects-under-it"
GROUP = "objects"
SERVICES = ["s3"]


_SEEDS = {
    "mydocuments/sample.txt": b"Hello, this is a sample text file!",
    "sample.csv": b"id,name\n1,alpha\n",
    "yourdocuments/sample.txt": b"Another sample text file.",
}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteObject on a folder-style name ("mydocuments/") that is no object succeeds and removes
    nothing beneath it; the folder leaves a delimiter listing only once its last key is deleted.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-pfxdel-")
    for key, body in _SEEDS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    resp = s3.delete_object(Bucket=bucket, Key="mydocuments/")
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"deleting a key that does not exist must answer 204; got {status!r}"

    flat = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or []]
    assert flat == sorted(_SEEDS), (
        f"deleting the folder-style name must leave every key in place; listing is {flat!r}"
    )
    grouped = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    prefixes = [p["Prefix"] for p in grouped.get("CommonPrefixes") or []]
    assert prefixes == ["mydocuments/", "yourdocuments/"], (
        f"both folders must still roll up as common prefixes; got {prefixes!r}"
    )
    root_contents = [o["Key"] for o in grouped.get("Contents") or []]
    assert root_contents == ["sample.csv"], (
        f"the one key with no delimiter must still be the sole root object; got {root_contents!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="mydocuments/sample.txt")["Body"].read()
    assert body == _SEEDS["mydocuments/sample.txt"], f"the nested file must still read back; got {body!r}"

    s3.delete_object(Bucket=bucket, Key="mydocuments/sample.txt")
    after = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    prefixes = [p["Prefix"] for p in after.get("CommonPrefixes") or []]
    contents = [o["Key"] for o in after.get("Contents") or []]
    assert (prefixes, contents) == (["yourdocuments/"], ["sample.csv"]), (
        f"with its only key deleted, mydocuments/ must leave the listing; got "
        f"CommonPrefixes={prefixes!r}, Contents={contents!r}"
    )

    from botocore.exceptions import ClientError

    try:
        s3.get_object(Bucket=bucket, Key="mydocuments/sample.txt")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == ("NoSuchKey", "The specified key does not exist."), (
            f"the deleted key must read back NoSuchKey; got {got!r}"
        )
    else:
        raise AssertionError("GetObject on the key just deleted must fail; it succeeded instead")


def _new_bucket(ctx, prefix: str, region: str | None = None, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose version-aware teardown is registered at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if region != "us-east-1" and "CreateBucketConfiguration" not in params:
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raises unless already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
