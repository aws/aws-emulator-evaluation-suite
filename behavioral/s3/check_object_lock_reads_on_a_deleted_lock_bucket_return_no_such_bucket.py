"""object-lock-reads-on-a-deleted-lock-bucket-return-no-such-bucket."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-reads-on-a-deleted-lock-bucket-return-no-such-bucket"
GROUP = "object-lock"
SERVICES = ["s3"]

_NO_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")
_RULE = {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}


def _refused(fn):
    """(Code, Message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _drop(s3, bucket: str) -> None:
    """Delete each remaining version, then the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _lock_config_refusal(ctx, s3, bucket: str):
    """Poll GetObjectLockConfiguration until it is refused; deletion may take a moment to show."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(15.0, min(120.0, (300.0 if left is None else left) - 60))
    while True:
        try:
            still = s3.get_object_lock_configuration(Bucket=bucket)
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the deleted bucket still served its lock configuration: "
                f"{still.get('ObjectLockConfiguration')!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Once a lock-enabled bucket is deleted, its lock configuration and a former object's legal
    hold read as NoSuchBucket rather than the stored state, and a new lock configuration is refused.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lkdel-").lower()
    key = "vault/statement.txt"

    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop(s3, b))

    # the object predates the default rule, so it carries no retention and stays deletable
    version = s3.put_object(Bucket=bucket, Key=key, Body=b"closing balance 1200\n",
                            ObjectLockLegalHoldStatus="OFF")["VersionId"]
    hold = s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version)
    assert hold.get("LegalHold") == {"Status": "OFF"}, (
        f"the stored version's legal hold read back as {hold.get('LegalHold')!r}"
    )

    s3.put_object_lock_configuration(
        Bucket=bucket,
        ObjectLockConfiguration={"ObjectLockEnabled": "Enabled", "Rule": _RULE},
    )
    stored = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert stored == {"ObjectLockEnabled": "Enabled", "Rule": _RULE}, (
        f"the live bucket's lock configuration read back as {stored!r}"
    )

    s3.delete_object(Bucket=bucket, Key=key, VersionId=version)
    s3.delete_bucket(Bucket=bucket)

    got = _lock_config_refusal(ctx, s3, bucket)
    assert got == _NO_BUCKET, f"the deleted bucket's lock configuration read answered {got!r}"

    got = _refused(lambda: s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version))
    assert got == _NO_BUCKET, f"the former version's legal-hold read answered {got!r}"

    got = _refused(lambda: s3.put_object_lock_configuration(
        Bucket=bucket,
        ObjectLockConfiguration={"ObjectLockEnabled": "Enabled", "Rule": _RULE},
    ))
    assert got == _NO_BUCKET, f"a lock configuration write to the deleted bucket answered {got!r}"

    head = _refused(lambda: s3.head_bucket(Bucket=bucket))
    assert head[0] == "404", f"HeadBucket on the deleted bucket answered {head!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
