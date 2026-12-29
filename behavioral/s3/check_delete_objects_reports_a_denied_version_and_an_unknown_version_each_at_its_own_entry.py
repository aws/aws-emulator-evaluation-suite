"""delete-objects-reports-a-denied-version-and-an-unknown-version-each-at-its-own-entry."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-reports-a-denied-version-and-an-unknown-version-each-at-its-own-entry"
GROUP = "multi-object-delete"
SERVICES = ["s3"]

_LOCKED = "pinned/"
_ABSENT_VERSION = "Zq7wYtXcVb3nM2kLp9sRd4fGh6jKa1Ue"
# A version id is an opaque URL-ready token; a constant, empty or short placeholder does not match.
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{16,}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_remove(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket; a refused entry raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
                if left.get("Errors"):
                    raise RuntimeError(f"emptying the bucket refused {len(left['Errors'])} entries")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versions(s3, bucket: str) -> set[tuple]:
    """Every (kind, key, version id) the bucket holds, kind being 'object' or 'marker'."""
    held: set[tuple] = set()
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        held |= {("object", v["Key"], v["VersionId"]) for v in page.get("Versions") or []}
        held |= {("marker", m["Key"], m["VersionId"]) for m in page.get("DeleteMarkers") or []}
    return held


def _refused(errors: list) -> dict:
    """Errors entries keyed by the (Key, VersionId) they name, valued (Code, Message)."""
    return {(e.get("Key"), e.get("VersionId")): (e.get("Code"), e.get("Message")) for e in errors}


def _until_version_delete_denied(s3, bucket: str, key: str, version: str) -> None:
    """Bounded wait until the new bucket policy refuses a version delete under the locked prefix."""
    for attempt in range(10):
        resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": key, "VersionId": version}]})
        if resp.get("Errors"):
            return
        if resp.get("Deleted"):
            raise AssertionError(f"the warm-up version was deleted before the deny applied: {resp['Deleted']!r}")
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the deny on s3:DeleteObjectVersion never refused a version delete")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """One DeleteObjects batch carries two refusals of different causes: a policy-denied version delete
    (AccessDenied) and an unknown version id (NoSuchVersion), each in Errors at its own Key and VersionId,
    while its neighbours delete a version and stack a delete marker.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    bucket = ctx.unique_name("sim2real-dobj-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_remove(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    free_drop = "loose/drop-me.txt"
    free_keep = "loose/keep-me.txt"
    locked_version = f"{_LOCKED}archive.txt"
    locked_plain = f"{_LOCKED}draft.txt"
    warm_up = f"{_LOCKED}warm-up.txt"
    vid = {}
    for key in (free_drop, free_keep, locked_version, locked_plain, warm_up):
        vid[key] = s3.put_object(Bucket=bucket, Key=key, Body=f"contents of {key}".encode())["VersionId"]
        assert isinstance(vid[key], str) and _VERSION_ID.fullmatch(vid[key]), (
            f"a versioned bucket must return a version id token for {key!r}, got {vid[key]!r}"
        )
    assert len(set(vid.values())) == len(vid), f"each put must mint its own version id, got {vid!r}"

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoVersionDeletesUnderPinned",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "s3:DeleteObjectVersion",
            "Resource": f"arn:{partition}:s3:::{bucket}/{_LOCKED}*",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket), "NoSuchBucket"))
    _until_version_delete_denied(s3, bucket, warm_up, vid[warm_up])

    batch = [
        {"Key": free_drop, "VersionId": vid[free_drop]},
        {"Key": locked_version, "VersionId": vid[locked_version]},
        {"Key": free_keep, "VersionId": _ABSENT_VERSION},
        {"Key": locked_plain},
    ]
    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    errors = resp.get("Errors") or []
    deleted = resp.get("Deleted") or []

    denied_message = (
        f"User: {caller} is not authorized to perform: s3:DeleteObjectVersion on resource: "
        f'"arn:{partition}:s3:::{bucket}/{locked_version}" with an explicit deny in a resource-based policy'
    )
    assert len(errors) == 2, f"exactly the two refused entries must be in Errors, got {errors!r}"
    assert _refused(errors) == {
        (locked_version, vid[locked_version]): ("AccessDenied", denied_message),
        (free_keep, _ABSENT_VERSION): ("NoSuchVersion", "The specified version does not exist."),
    }, f"each refusal must sit at its own Key and VersionId with its own code and message, got {errors!r}"

    assert len(deleted) == 2, f"exactly the two accepted entries must be in Deleted, got {deleted!r}"
    by_key = {d["Key"]: d for d in deleted}
    assert by_key.get(free_drop) == {"Key": free_drop, "VersionId": vid[free_drop]}, (
        f"the version delete must echo its Key and VersionId and stack no marker, got {by_key.get(free_drop)!r}"
    )
    marker = by_key.get(locked_plain) or {}
    assert marker.get("DeleteMarker") is True and "VersionId" not in marker, (
        f"the delete without a version id must report a new delete marker, got {marker!r}"
    )
    marker_vid = marker.get("DeleteMarkerVersionId")
    assert isinstance(marker_vid, str) and _VERSION_ID.fullmatch(marker_vid) and marker_vid not in vid.values(), (
        f"the delete marker must carry a fresh version id token distinct from every object version, got {marker_vid!r}"
    )

    held = _versions(s3, bucket)
    expected = {
        ("object", free_keep, vid[free_keep]),
        ("object", locked_version, vid[locked_version]),
        ("object", locked_plain, vid[locked_plain]),
        ("marker", locked_plain, marker_vid),
        ("object", warm_up, vid[warm_up]),
    }
    assert held == expected, (
        f"only the accepted entries may change the bucket: missing {sorted(expected - held)!r}, "
        f"unexpected {sorted(held - expected)!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    retry = {"Key": locked_version, "VersionId": vid[locked_version]}
    for attempt in range(10):
        again = s3.delete_objects(Bucket=bucket, Delete={"Objects": [retry]})
        if not again.get("Errors"):
            break
        time.sleep(min(2 ** attempt, 8))
    assert again.get("Errors") is None and again.get("Deleted") == [retry], (
        f"with the deny removed the same version delete must succeed, got {again!r}"
    )
    left = {(k, key, v) for k, key, v in _versions(s3, bucket) if key == locked_version}
    assert left == set(), f"the version deleted after the restore must be gone, still held: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
