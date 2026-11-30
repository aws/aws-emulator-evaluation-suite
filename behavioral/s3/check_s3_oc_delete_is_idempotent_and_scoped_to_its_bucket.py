"""s3-oc-delete-is-idempotent-and-scoped-to-its-bucket."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-oc-delete-is-idempotent-and-scoped-to-its-bucket"
GROUP = "ownership-controls-delete"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_NOT_FOUND_MSG = 'The bucket ownership controls were not found'


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteBucketOwnershipControls answers an empty body twice and spares a sibling's rule.

    The target then reads OwnershipControlsNotFoundError while the sibling keeps ObjectWriter.
    """
    s3 = ctx.client("s3")
    target = _new_bucket(ctx, s3, "sim2real-oc-del-")
    sibling = _new_bucket(ctx, s3, "sim2real-oc-sib-", ObjectOwnership="ObjectWriter")
    first = _body(s3.delete_bucket_ownership_controls(Bucket=target))
    second = _body(s3.delete_bucket_ownership_controls(Bucket=target))
    assert (first, second) == ({}, {}), (
        f"both deletes must answer an empty body (204), the repeat included; got {first!r} then {second!r}"
    )
    code, message = _error(lambda: s3.get_bucket_ownership_controls(Bucket=target))
    assert code == "OwnershipControlsNotFoundError", (
        f"after the deletes the target must have no ownership controls; GetBucketOwnershipControls "
        f"answered {code!r}"
    )
    assert message == _NOT_FOUND_MSG, (
        f"the not-found answer must carry the exact message {_NOT_FOUND_MSG!r}; "
        f"got {message!r}"
    )
    rules = _rules(s3, sibling)
    assert rules == ["ObjectWriter"], (
        f"deleting {target!r}'s controls must not touch {sibling!r}; it now reads {rules!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    _create(ctx, s3, bucket, **create_kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


def _body(resp: dict) -> dict:
    """A response minus ResponseMetadata: which KEYS are present is part of the claim."""
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
