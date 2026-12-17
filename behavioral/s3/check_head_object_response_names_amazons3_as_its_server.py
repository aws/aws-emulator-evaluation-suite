"""head-object-response-names-amazons3-as-its-server."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-object-response-names-amazons3-as-its-server"
GROUP = "response-headers"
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A HeadObject answer, which has no body, still carries the Server: AmazonS3 header beside the
    object's length and type, so a metadata probe identifies the S3 origin as a read does."""
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    key = "pages/index.html"
    body = f"<p>{ctx.unique_name('srv-')}</p>".encode()
    s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="text/html")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    head = s3.head_object(Bucket=bucket, Key=key)
    headers = head["ResponseMetadata"]["HTTPHeaders"]
    assert head["ContentLength"] == len(body), (
        f"HeadObject reported ContentLength {head['ContentLength']!r}, expected {len(body)}"
    )
    assert head["ContentType"] == "text/html", f"HeadObject Content-Type was {head['ContentType']!r}"
    assert headers.get("server") == "AmazonS3", (
        f"HeadObject answered with Server {headers.get('server')!r}, expected 'AmazonS3'; "
        f"headers were {sorted(headers)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
