"""converse-sixth-s3-document-in-one-request-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-sixth-s3-document-in-one-request-rejected"
GROUP = "document-understanding"
SERVICES = ["bedrock-runtime", "s3"]

_MODEL = "amazon.nova-lite-v1:0"
_MAX_DOCUMENTS = 5
_TOO_MANY = (
    "You can\u2019t include more than 5 documents in a request. Reduce the number of documents "
    "and retry your request."
)


def _converse(brt, bucket: str, keys: list[str]) -> dict:
    blocks = [
        {"document": {"format": "txt", "name": f"shelf note {i}",
                      "source": {"s3Location": {"uri": f"s3://{bucket}/{k}"}}}}
        for i, k in enumerate(keys, start=1)
    ]
    blocks.append({"text": "Exactly one attached note names a batch label. "
                           "Reply with that label only."})
    return brt.converse(
        modelId=_MODEL,
        messages=[{"role": "user", "content": blocks}],
        inferenceConfig={"maxTokens": 30, "temperature": 0.0},
    )


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an accepted call raises with its answer."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a request over the document limit was answered: {out!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """One Converse request takes at most five documents: five s3Location documents are answered
    from their content, and adding a sixth from the same bucket is refused.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/modalities-document.html
    """
    brt = ctx.client("bedrock-runtime")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-docs-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, so that Region sends none.
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    keys = [f"shelf/note-{n}.txt" for n in range(1, _MAX_DOCUMENTS + 2)]

    def _empty_then_delete() -> None:
        try:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_then_delete)
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "document-count"}]})
    suffix = bucket.rsplit("-", 1)[-1].upper()
    first_label, last_label = f"BL-{suffix}-A", f"BL-{suffix}-F"
    labels = {keys[0]: first_label, keys[-1]: last_label}
    for n, k in enumerate(keys, start=1):
        line = f"Batch label: {labels[k]}" if k in labels else "This note names no batch label"
        s3.put_object(Bucket=bucket, Key=k,
                      Body=f"Shelf {n} holds {n * 3} boxes.\n{line}.\n".encode(),
                      ContentType="text/plain")

    at_limit = _converse(brt, bucket, keys[:_MAX_DOCUMENTS])
    assert at_limit["stopReason"] in ("end_turn", "max_tokens"), (
        f"five S3 documents must be answered; stopReason={at_limit['stopReason']!r}"
    )
    assert at_limit["output"]["message"]["role"] == "assistant", (
        f"the answer comes from the assistant: {at_limit['output']['message']!r}"
    )
    said = "".join(b.get("text", "") for b in at_limit["output"]["message"]["content"])
    assert first_label in said and last_label not in said, (
        f"notes 1-5 hold only {first_label!r}; the answer was {said!r}"
    )

    got = _refused(lambda: _converse(brt, bucket, keys))
    assert got == ("ValidationException", _TOO_MANY), (
        f"six S3 documents in one request gave {got!r}"
    )

    listed = s3.list_objects_v2(Bucket=bucket, Prefix="shelf/")
    assert sorted(o["Key"] for o in listed.get("Contents", [])) == sorted(keys), (
        f"the refused request must leave every note in place: {listed.get('Contents')!r}"
    )
    again = _converse(brt, bucket, keys[1:])
    assert again["usage"]["inputTokens"] > 0 and again["stopReason"] in ("end_turn", "max_tokens"), (
        f"five documents including the sixth note are answered: {again!r}"
    )
    said = "".join(b.get("text", "") for b in again["output"]["message"]["content"])
    assert last_label in said and first_label not in said, (
        f"notes 2-6 hold only {last_label!r}, read from the sixth object; the answer was {said!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
