"""delete-objects-bypass-still-refuses-a-legal-hold-version-entry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-bypass-still-refuses-a-legal-hold-version-entry"
GROUP = "object-lock-batch-delete"
SERVICES = ["s3"]

def _versions(s3, bucket: str) -> tuple[list[tuple], list[tuple]]:
    """(versions, delete markers) of the bucket as sorted (key, version id) pairs."""
    vers: list[tuple] = []
    marks: list[tuple] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        vers += [(v["Key"], v["VersionId"]) for v in page.get("Versions") or []]
        marks += [(m["Key"], m["VersionId"]) for m in page.get("DeleteMarkers") or []]
    return sorted(vers), sorted(marks)


def _empty_and_drop(s3, bucket: str) -> None:
    """Lift every legal hold, delete every version and marker bypassing governance, drop the bucket."""
    try:
        vers, marks = _versions(s3, bucket)
        for key, vid in vers:
            s3.put_object_legal_hold(
                Bucket=bucket, Key=key, VersionId=vid, LegalHold={"Status": "OFF"}
            )
        entries = [{"Key": k, "VersionId": v} for k, v in vers + marks]
        if entries:
            left = s3.delete_objects(
                Bucket=bucket,
                Delete={"Objects": entries, "Quiet": True},
                BypassGovernanceRetention=True,
            ).get("Errors")
            if left:
                raise AssertionError(f"teardown could not delete {len(left)} version(s): {left!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A DeleteObjects batch sent with BypassGovernanceRetention deletes a governance-retained
    version, a free version and places a marker on a held key, yet refuses only the legal-hold
    version entry, by key and version id, until the hold is lifted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dolh-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    held, kept, plain = "batch/held.csv", "batch/retained.csv", "batch/plain.csv"
    v_held = s3.put_object(Bucket=bucket, Key=held, Body=b"held,row\n")["VersionId"]
    v_kept = s3.put_object(Bucket=bucket, Key=kept, Body=b"retained,row\n")["VersionId"]
    v_plain = s3.put_object(Bucket=bucket, Key=plain, Body=b"plain,row\n")["VersionId"]

    s3.put_object_legal_hold(
        Bucket=bucket, Key=held, VersionId=v_held, LegalHold={"Status": "ON"}
    )
    s3.put_object_retention(
        Bucket=bucket, Key=kept, VersionId=v_kept,
        Retention={"Mode": "GOVERNANCE",
                   "RetainUntilDate": datetime.now(timezone.utc) + timedelta(days=1)},
    )
    hold = s3.get_object_legal_hold(Bucket=bucket, Key=held, VersionId=v_held)["LegalHold"]
    assert hold == {"Status": "ON"}, f"the hold must read back ON before the batch; got {hold!r}"

    resp = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [
            {"Key": held},
            {"Key": held, "VersionId": v_held},
            {"Key": kept, "VersionId": v_kept},
            {"Key": plain, "VersionId": v_plain},
        ]},
        BypassGovernanceRetention=True,
    )
    errors = [
        (e.get("Key"), e.get("VersionId"), e.get("Code"), e.get("Message"))
        for e in resp.get("Errors") or []
    ]
    assert len(errors) == 1, f"exactly one entry must be refused; got {errors!r}"
    assert errors[0] == (held, v_held, "AccessDenied",
                         "Access Denied because object protected by object lock."), (
        f"exactly the legal-hold version entry must be refused, naming its key and version id; "
        f"got {errors!r}"
    )
    deleted = resp.get("Deleted") or []
    by_version = sorted(
        (d["Key"], d["VersionId"]) for d in deleted if d.get("VersionId")
    )
    assert by_version == sorted([(kept, v_kept), (plain, v_plain)]), (
        f"the retained version (bypassed) and the plain version must both be reported deleted; "
        f"got {deleted!r}"
    )
    markers = [d for d in deleted if not d.get("VersionId")]
    assert len(markers) == 1 and markers[0]["Key"] == held and markers[0].get("DeleteMarker") is True, (
        f"the versionless entry on the held key must be reported as one new delete marker; "
        f"got {markers!r}"
    )
    marker_vid = markers[0].get("DeleteMarkerVersionId")
    assert marker_vid and marker_vid != v_held, (
        f"the new marker must carry its own version id, distinct from the held version; "
        f"got {marker_vid!r}"
    )

    vers, marks = _versions(s3, bucket)
    assert vers == [(held, v_held)], (
        f"only the legal-hold version may survive the batch; versions left are {vers!r}"
    )
    assert marks == [(held, marker_vid)], (
        f"the held key must carry exactly the marker the batch reported; markers are {marks!r}"
    )
    hold = s3.get_object_legal_hold(Bucket=bucket, Key=held, VersionId=v_held)["LegalHold"]
    assert hold == {"Status": "ON"}, f"the refused delete must leave the hold ON; got {hold!r}"

    s3.put_object_legal_hold(
        Bucket=bucket, Key=held, VersionId=v_held, LegalHold={"Status": "OFF"}
    )
    again = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": held, "VersionId": v_held}]},
        BypassGovernanceRetention=True,
    )
    assert not again.get("Errors"), (
        f"with the hold lifted the same entry must not be refused; got {again.get('Errors')!r}"
    )
    gone = [(d["Key"], d.get("VersionId")) for d in again.get("Deleted") or []]
    assert gone == [(held, v_held)], f"the lifted version must be reported deleted; got {gone!r}"

    vers, marks = _versions(s3, bucket)
    assert (vers, marks) == ([], [(held, marker_vid)]), (
        f"after the retry only the marker may remain; versions {vers!r}, markers {marks!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
