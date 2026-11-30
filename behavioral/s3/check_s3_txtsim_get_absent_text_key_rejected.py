"""s3-txtsim-get-absent-text-key-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-txtsim-get-absent-text-key-rejected"
GROUP = "objects"
SERVICES = ["s3"]

BODY = b"sample text file uploaded to S3."

#: The exact messages AWS returns: GetObject's error body names the key; a bodiless HeadObject
#: 404 carries only the HTTP reason phrase.
_NO_SUCH_KEY_MSG = "The specified key does not exist."
_HEAD_404_MSG = "Not Found"


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A bare basename does not shadow-match a key seeded only under a prefix: GetObject and
    HeadObject on `sample.txt` are rejected even though `mydocuments/sample.txt` exists, and the
    rejected reads create nothing and leave the real key readable.
    """
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-docs")
    s3 = _s3(ctx)
    s3.put_object(Bucket=name, Key="mydocuments/sample.txt", Body=BODY)

    code, message = _rejection(lambda: s3.get_object(Bucket=name, Key="sample.txt"))
    assert code == "NoSuchKey", f"GetObject on an absent key returned {code!r}; real AWS returns NoSuchKey"
    assert message == _NO_SUCH_KEY_MSG, (
        f"NoSuchKey must carry S3's own message {_NO_SUCH_KEY_MSG!r}; got {message!r}"
    )
    head_code, head_message = _rejection(lambda: s3.head_object(Bucket=name, Key="sample.txt"))
    assert head_code == "404", f"HeadObject on an absent key returned {head_code!r}; real AWS answers 404"
    assert head_message == _HEAD_404_MSG, (
        f"a bodiless HeadObject 404 carries only the reason phrase {_HEAD_404_MSG!r}; got {head_message!r}"
    )
    keys = _keys(s3, name)
    assert keys == ["mydocuments/sample.txt"], (
        f"the rejected reads must not create anything; the bucket lists {keys!r}"
    )

    control = s3.get_object(Bucket=name, Key="mydocuments/sample.txt")["Body"].read()
    assert control == BODY, f"the key that exists must still read back {BODY!r}; got {control!r}"


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _s3(ctx, region=None):
    return ctx.client("s3", region=region) if region else ctx.client("s3")


def _make_bucket(ctx, name: str, *, region=None, harden=True) -> str:
    """Create `name` in `region` (default: the check's region)
    — versioned, SSE-S3 by default, all public access blocked — and register its purge FIRST.

    us-east-1 is the one region whose CreateBucket takes NO LocationConstraint; every other region
    requires one naming itself.
    """
    region = region or ctx.region
    s3 = _s3(ctx, region)
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))
    kwargs = {"Bucket": name}
    # region-pinned contract: us-east-1 is the one region whose CreateBucket omits the constraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    _poll_until(lambda: _bucket_answers(s3, name), bool, timeout_s=60.0,
                description=f"bucket {name} answers HeadBucket")
    if harden:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return name


def _bucket_answers(s3, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        return False
    return True


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; raise on any failure but
    the bucket already being gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise RuntimeError(f"could not purge bucket {bucket}: {exc}") from exc


def _keys(s3, bucket: str, prefix: str = "") -> list[str]:
    """Every key under `prefix`, in the order the service returned them, following the token."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents") or []]
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
