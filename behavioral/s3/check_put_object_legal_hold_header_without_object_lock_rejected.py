"""put-object-legal-hold-header-without-object-lock-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-legal-hold-header-without-object-lock-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_MISSING_LOCK = ("InvalidRequest", "Bucket is missing ObjectLockConfiguration")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _new_bucket(ctx, s3, bucket: str, **extra) -> None:
    args = {"Bucket": bucket, **extra}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drop_bucket(s3, bucket: str) -> None:
    """Lift each legal hold, delete every version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []):
                if s3.head_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]).get(
                        "ObjectLockLegalHoldStatus") == "ON":
                    s3.put_object_legal_hold(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                             LegalHold={"Status": "OFF"})
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            for m in page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versions_of(s3, bucket: str, key: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        ids += [v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key]
        ids += [m["VersionId"] for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return ids


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObject carrying a legal-hold header is refused on a bucket without Object Lock and
    writes no version; the same upload without the header is stored there, and with the header
    on an Object Lock bucket it is stored with the hold ON."""
    s3 = ctx.client("s3")
    plain = ctx.unique_name("sim2real-lhhdr-")
    _new_bucket(ctx, s3, plain)
    ctx.on_cleanup(lambda: _drop_bucket(s3, plain))
    s3.put_bucket_versioning(Bucket=plain, VersioningConfiguration={"Status": "Enabled"})

    key = "ledger/entries.csv"
    body = b"account,amount\nA-1,42\n"
    got = _refusal(lambda: s3.put_object(Bucket=plain, Key=key, Body=body,
                                         ObjectLockLegalHoldStatus="ON"))
    assert got == _MISSING_LOCK, f"PutObject with a legal-hold header gave {got!r}, expected {_MISSING_LOCK!r}"

    leaked = _versions_of(s3, plain, key)
    assert leaked == [], f"the refused upload left {len(leaked)} version(s) of the key behind"
    head = _refusal(lambda: s3.head_object(Bucket=plain, Key=key))
    assert head == ("404", "Not Found"), f"HeadObject after the refused upload answered {head!r}, expected ('404', 'Not Found')"

    # Legal neighbour: the identical upload without the header is accepted on the same bucket.
    stored = s3.put_object(Bucket=plain, Key=key, Body=body)
    fetched = s3.get_object(Bucket=plain, Key=key, VersionId=stored["VersionId"])
    assert fetched["Body"].read() == body, "the header-free upload did not read back its own bytes"
    assert "ObjectLockLegalHoldStatus" not in fetched, (
        f"an object in a bucket without Object Lock reports a legal hold: "
        f"{fetched.get('ObjectLockLegalHoldStatus')!r}"
    )

    # Twin: the header-carrying upload succeeds once the bucket has Object Lock.
    locked = ctx.unique_name("sim2real-lhhdr-lk-")
    _new_bucket(ctx, s3, locked, ObjectLockEnabledForBucket=True)
    ctx.on_cleanup(lambda: _drop_bucket(s3, locked))
    held = s3.put_object(Bucket=locked, Key=key, Body=body, ObjectLockLegalHoldStatus="ON")
    hold = s3.get_object_legal_hold(Bucket=locked, Key=key, VersionId=held["VersionId"])["LegalHold"]
    assert hold == {"Status": "ON"}, f"GetObjectLegalHold on the upload made with the header returned {hold!r}"
    head = s3.head_object(Bucket=locked, Key=key, VersionId=held["VersionId"])
    assert head.get("ObjectLockLegalHoldStatus") == "ON", (
        f"HeadObject reports legal hold {head.get('ObjectLockLegalHoldStatus')!r}, expected 'ON'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
