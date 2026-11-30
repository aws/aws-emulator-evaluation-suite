"""website-error-document-key-of-one-char-kept-after-empty-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'website-error-document-key-of-one-char-kept-after-empty-key-rejected'
GROUP = 'website'
SERVICES = ['s3']

_BAD_KEY = ("InvalidArgument", "The ErrorDocument Key is not well formed")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _site(error_key: str) -> dict:
    return {"IndexDocument": {"Suffix": "home.html"}, "ErrorDocument": {"Key": error_key}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A one-character ErrorDocument key is the shortest S3 stores; an empty one is refused
    and the website configuration already on the bucket is left exactly as it was.
    """
    s3 = ctx.client("s3")
    # Client-side length checks would stop the empty key before it reaches S3.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-weberr-")

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=_site("x"))
    first = s3.get_bucket_website(Bucket=bucket)
    assert first.get("ErrorDocument") == {"Key": "x"}, (
        f"a one-character ErrorDocument key read back as {first.get('ErrorDocument')!r}"
    )
    assert first.get("IndexDocument") == {"Suffix": "home.html"}, (
        f"IndexDocument read back as {first.get('IndexDocument')!r}"
    )

    got = _refusal(lambda: raw.put_bucket_website(Bucket=bucket, WebsiteConfiguration=_site("")))
    assert got == _BAD_KEY, f"an empty ErrorDocument key gave {got!r}, expected {_BAD_KEY!r}"

    after = s3.get_bucket_website(Bucket=bucket)
    assert after.get("ErrorDocument") == {"Key": "x"}, (
        f"after the refused put the ErrorDocument is {after.get('ErrorDocument')!r}, not the stored 'x'"
    )
    assert after.get("IndexDocument") == {"Suffix": "home.html"}, (
        f"after the refused put the IndexDocument is {after.get('IndexDocument')!r}"
    )

    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=_site("y"))
    final = s3.get_bucket_website(Bucket=bucket)
    assert final.get("ErrorDocument") == {"Key": "y"}, (
        f"a second one-character key read back as {final.get('ErrorDocument')!r}, expected 'y'"
    )

    s3.delete_bucket_website(Bucket=bucket)
    gone = _refusal(lambda: s3.get_bucket_website(Bucket=bucket))
    want = ("NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration")
    assert gone == want, f"reading the deleted website configuration gave {gone!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
