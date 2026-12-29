"""converse-document-from-s3-location-answers-with-the-text-it-holds."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-document-from-s3-location-answers-with-the-text-it-holds"
GROUP = "document-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_SYSTEM = [{"text": "You read the attached document and reply with only the value asked for."}]
_QUESTION = "What is the ticket code in the note? Reply with the code only."


def _note(code: str) -> bytes:
    return (
        "Facilities note\n"
        "The loading dock reopens on Monday.\n"
        f"Ticket code: {code}\n"
        "Bring your badge.\n"
    ).encode()


def _turn(brt, source: dict) -> dict:
    return brt.converse(
        modelId=_MODEL,
        system=_SYSTEM,
        messages=[{"role": "user", "content": [
            {"document": {"format": "txt", "name": "facilities note", "source": source}},
            {"text": _QUESTION},
        ]}],
        inferenceConfig={"maxTokens": 40, "temperature": 0.0},
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Converse document block whose source is an s3Location is read from the caller's bucket:
    the assistant message quotes a code only that object holds, counting the inline bytes' tokens.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
    Reference: https://docs.aws.amazon.com/nova/latest/userguide/modalities-document.html
    """
    brt = ctx.client("bedrock-runtime")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-doc-").lower()
    code = "TK-" + bucket.rsplit("-", 1)[-1].upper()
    # S3 refuses a LocationConstraint naming us-east-1, so that Region sends none.
    params = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **params)
    key = "notes/facilities.txt"

    def _remove() -> None:
        try:
            s3.delete_object(Bucket=bucket, Key=key)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_remove)
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "document-s3"}]})
    note = _note(code)
    s3.put_object(Bucket=bucket, Key=key, Body=note, ContentType="text/plain")

    answer = _turn(brt, {"s3Location": {"uri": f"s3://{bucket}/{key}"}})
    message = answer["output"]["message"]
    assert message["role"] == "assistant", f"the reply's role is {message['role']!r}"
    texts = [b["text"] for b in message["content"] if "text" in b]
    assert texts, f"the assistant message carries no text block: {message['content']!r}"
    assert code in "".join(texts), (
        f"the answer must quote {code!r}, which only the S3 object holds; got {texts!r}"
    )
    assert answer["stopReason"] == "end_turn", (
        f"a short quote within maxTokens ends its turn; stopReason={answer['stopReason']!r}"
    )

    inline = _turn(brt, {"bytes": note})
    assert answer["usage"]["inputTokens"] == inline["usage"]["inputTokens"], (
        f"the note read from S3 must count the tokens of the same bytes sent inline; "
        f"s3Location={answer['usage']!r} bytes={inline['usage']!r}"
    )
    assert answer["usage"]["totalTokens"] == (
        answer["usage"]["inputTokens"] + answer["usage"]["outputTokens"]
    ), f"totalTokens must be input plus output: {answer['usage']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
