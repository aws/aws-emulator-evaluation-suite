"""converse-document-s3-location-of-an-unwritten-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-document-s3-location-of-an-unwritten-key-rejected"
GROUP = "multimodal-s3-input"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_WRITTEN = "notes/ledger.txt"
_UNWRITTEN = "notes/ledger-missing.txt"
_LEDGER = b"Ledger entry: the warehouse on Pier Nine holds forty crates of lanterns.\n"
_LIMITS = {"maxTokens": 24, "temperature": 0.0}


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _about(uri, owner):
    return [{"role": "user", "content": [
        {"document": {"format": "txt", "name": "ledger",
                      "source": {"s3Location": {"uri": uri, "bucketOwner": owner}}}},
        {"text": "How many crates does the ledger list?"}]}]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A document block whose s3Location names a key absent from the caller's own bucket is refused
    with ValidationException, while the written key beside it in the same bucket is read.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_DocumentSource.html
    """
    s3 = ctx.client("s3")
    rt = ctx.client("bedrock-runtime")

    bucket = ctx.unique_name("sim2real-xsvc-brt-doc-").lower()
    where = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} \
        if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_WRITTEN, Body=_LEDGER, ContentType="text/plain")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_WRITTEN), "NoSuchKey"))

    # Positive control: the written neighbour in the same bucket is fetched and read.
    read = rt.converse(modelId=_MODEL, messages=_about(f"s3://{bucket}/{_WRITTEN}", ctx.account),
                       inferenceConfig=_LIMITS)
    inline_msgs = _about(f"s3://{bucket}/{_WRITTEN}", ctx.account)
    inline_msgs[0]["content"][0]["document"]["source"] = {"bytes": _LEDGER}
    inline = rt.converse(modelId=_MODEL, messages=inline_msgs, inferenceConfig=_LIMITS)
    question_only = rt.converse(
        modelId=_MODEL, messages=[{"role": "user", "content": [inline_msgs[0]["content"][1]]}],
        inferenceConfig=_LIMITS)
    assert read["usage"]["outputTokens"] > 0, (
        f"the document read from S3 produced no answer: usage={read['usage']!r}")
    assert read["usage"]["inputTokens"] == inline["usage"]["inputTokens"], (
        f"the document read from S3 should bill the input tokens of its bytes sent inline; "
        f"s3Location={read['usage']['inputTokens']} inline={inline['usage']['inputTokens']}")
    assert read["usage"]["inputTokens"] > question_only["usage"]["inputTokens"], (
        f"the document read from S3 should add input tokens over the bare question; with it "
        f"{read['usage']['inputTokens']}, without {question_only['usage']['inputTokens']}")

    missing_uri = f"s3://{bucket}/{_UNWRITTEN}"
    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_UNWRITTEN))
    assert head[0] == "404", f"the unwritten key should be absent from the bucket; got {head!r}"

    code, message = _refusal(lambda: rt.converse(
        modelId=_MODEL, messages=_about(missing_uri, ctx.account), inferenceConfig=_LIMITS))
    expected = "Provided S3Location not found"
    assert (code, message) == ("ValidationException", expected), (
        f"a document s3Location naming an unwritten key should be refused; expected "
        f"{('ValidationException', expected)!r}, got {(code, message)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
