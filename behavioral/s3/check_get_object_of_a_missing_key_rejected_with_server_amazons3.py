"""get-object-of-a-missing-key-rejected-with-server-amazons3."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-of-a-missing-key-rejected-with-server-amazons3"
GROUP = "errors"
SERVICES = ["s3"]

_TAGS = {"TagSet": [{"Key": "sim2real", "Value": "true"}]}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless the resource is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, s3):
    """A new private bucket in the run's region, tagged and registered for deletion."""
    name = ctx.unique_name("sim2real-behav-srv-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging=_TAGS)
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject of a key the bucket never held is refused NoSuchKey with S3's exact message, and
    that 404 error answer carries Server: AmazonS3 just as the stored neighbour's 200 does."""
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    key = "present.txt"
    body = ctx.unique_name("present-").encode()
    s3.put_object(Bucket=bucket, Key=key, Body=body)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    control = s3.get_object(Bucket=bucket, Key=key)
    control_server = control["ResponseMetadata"]["HTTPHeaders"].get("server")
    assert control["Body"].read() == body, "the stored neighbour did not read back its own bytes"
    assert control_server == "AmazonS3", f"the 200 answer named Server {control_server!r}"

    missing = "absent.txt"
    try:
        got = s3.get_object(Bucket=bucket, Key=missing)
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        headers = exc.response["ResponseMetadata"]["HTTPHeaders"]
    else:
        raise AssertionError(f"GetObject of a key never written succeeded: {got!r}")
    assert (status, err.get("Code")) == (404, "NoSuchKey"), (
        f"GetObject of a missing key answered {status} {err.get('Code')!r}, expected 404 NoSuchKey"
    )
    assert err.get("Message") == "The specified key does not exist.", (
        f"the NoSuchKey message was {err.get('Message')!r}"
    )
    assert err.get("Key") == missing, f"the error names key {err.get('Key')!r}, expected {missing!r}"
    assert headers.get("server") == "AmazonS3", (
        f"the 404 error answer named Server {headers.get('server')!r}, expected 'AmazonS3'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
