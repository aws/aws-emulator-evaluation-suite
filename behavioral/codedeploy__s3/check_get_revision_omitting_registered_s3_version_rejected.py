"""get-revision-omitting-registered-s3-version-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-revision-omitting-registered-s3-version-rejected"
GROUP = "revision-source"
SERVICES = ["codedeploy", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_NOT_FOUND = ("RevisionDoesNotExistException", "No application revision found for revision.")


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


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the lookup was answered instead of refused: {got.get('revision')!r}")


def _listed(cd, app: str) -> list[dict]:
    pages = cd.get_paginator("list_application_revisions").paginate(applicationName=app)
    return [r["s3Location"] for page in pages for r in page["revisions"]
            if r["revisionType"] == "S3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A revision registered with an S3 object's version and ETag is found only when both are
    given again: dropping either is RevisionDoesNotExistException, while one registered bare
    is found bare.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/application-revisions-view-details.html
    """
    cd = ctx.client("codedeploy")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-cdrev-").lower()[:63]
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    pinned_key, bare_key = "bundle/pinned.json", "bundle/bare.json"
    body = b'{"version": 0.0, "Resources": []}'
    put = s3.put_object(Bucket=bucket, Key=pinned_key, Body=body)
    s3.put_object(Bucket=bucket, Key=bare_key, Body=body)
    version, etag = put["VersionId"], put["ETag"].strip('"')
    assert isinstance(version, str) and version and version != "null", (
        f"a write to a versioned bucket returned version id {version!r}"
    )
    assert re.fullmatch(r"[0-9a-f]{32}", etag), f"a single-part write returned ETag {etag!r}"

    app = ctx.unique_name("sim2real-xsvc-cdrev-app-")[:100]
    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))

    full = {"bucket": bucket, "key": pinned_key, "bundleType": "JSON",
            "version": version, "eTag": etag}
    bare = {"bucket": bucket, "key": bare_key, "bundleType": "JSON"}
    for loc in (full, bare):
        cd.register_application_revision(
            applicationName=app, revision={"revisionType": "S3", "s3Location": loc})

    def get(loc: dict) -> dict:
        return cd.get_application_revision(
            applicationName=app, revision={"revisionType": "S3", "s3Location": loc})

    found = get(full)
    assert found["revision"]["s3Location"] == full, (
        f"the registered location read back as {found['revision']['s3Location']!r}"
    )
    found_bare = get(bare)
    assert found_bare["revision"]["s3Location"] == bare, (
        f"a revision registered without version or ETag read back as "
        f"{found_bare['revision']['s3Location']!r}"
    )

    no_version = {k: v for k, v in full.items() if k != "version"}
    got = _refused(lambda: get(no_version))
    assert got == _NOT_FOUND, f"omitting the registered version gave {got!r}"
    no_etag = {k: v for k, v in full.items() if k != "eTag"}
    got = _refused(lambda: get(no_etag))
    assert got == _NOT_FOUND, f"omitting the registered ETag gave {got!r}"

    # The refused lookups registered nothing: the listing still holds just the two locations.
    deadline = time.monotonic() + 30
    while True:
        listed = _listed(cd, app)
        if len(listed) == 2 or time.monotonic() > deadline:
            break
        time.sleep(2)
    keyed = sorted(listed, key=lambda loc: loc["key"])
    assert keyed == [bare, full], f"the application lists S3 revisions {keyed!r}"

    again = get(full)
    assert again["revision"]["s3Location"] == full, (
        f"the full location stopped resolving after the refusals: {again['revision']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
