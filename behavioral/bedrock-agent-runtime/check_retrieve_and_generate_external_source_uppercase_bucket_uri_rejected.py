"""retrieve-and-generate-external-source-uppercase-bucket-uri-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-and-generate-external-source-uppercase-bucket-uri-rejected"
GROUP = "external-sources"
SERVICES = ["bedrock-agent-runtime"]

_GENERATOR = "amazon.nova-lite-v1:0"
# The refusal quotes the modelled pattern without its ^ and $ anchors.
_URI_PATTERN = "s3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/.{1,1024}"
_MEMBER = "retrieveAndGenerateConfiguration.externalSourcesConfiguration.sources.1.member.s3Location.uri"


def _caught(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was answered: {answer!r}")


def _gone_on(undo, *missing):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return run_undo


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """RetrieveAndGenerate over an external S3 document refuses a URI whose bucket label holds an
    upper-case letter with the S3Uri pattern's ValidationException, while the lower-case URI of the
    same object passes validation and is refused only by the later generation-model check.
    """
    s3 = ctx.client("s3")
    runtime = ctx.client("bedrock-agent-runtime")

    bucket = ctx.unique_name("sim2real-extsrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone_on(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    phrase = "LANTERN" + ctx.unique_name("q").replace("-", "").upper()
    key = "dock-notice.txt"
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=f"Dock notice. The gate passphrase for the east dock is {phrase}.".encode("utf-8"),
        ContentType="text/plain",
    )
    ctx.on_cleanup(_gone_on(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_GENERATOR}"

    def _ask(uri):
        return runtime.retrieve_and_generate(
            input={"text": "What is the gate passphrase for the east dock?"},
            retrieveAndGenerateConfiguration={
                "type": "EXTERNAL_SOURCES",
                "externalSourcesConfiguration": {
                    "modelArn": model_arn,
                    "sources": [{"sourceType": "S3", "s3Location": {"uri": uri}}],
                },
            },
        )

    # The legal neighbour: the object's own lower-case URI passes request validation and is
    # refused one step later, by the generation model check, so the URI is not what stops it.
    good_uri = f"s3://{bucket}/{key}"
    code, message = _caught(lambda: _ask(good_uri))
    assert (code, message) == (
        "ValidationException",
        "The provided model is not supported for EXTERNAL_SOURCES RetrieveAndGenerateType. "
        "Update the model arn then retry your request.",
    ), f"the well-formed URI answered {(code, message)!r}"

    # The break: one character of the bucket label in upper case.
    bad_uri = f"s3://{bucket[0].upper()}{bucket[1:]}/{key}"
    code, message = _caught(lambda: _ask(bad_uri))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{bad_uri}' at '{_MEMBER}' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_URI_PATTERN}",
    ), f"the upper-case bucket URI answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
