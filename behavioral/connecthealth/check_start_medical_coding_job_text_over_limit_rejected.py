"""start-medical-coding-job-text-over-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-medical-coding-job-text-over-limit-rejected"
GROUP = "data-plane"
SERVICES = ["connecthealth"]

_TEXT_LIMIT = 100_000
_SENTENCE = "Patient seen for routine wellness review with no new complaints today. "


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object the bucket holds, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if keys:
            result = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            if result.get("Errors"):
                raise AssertionError(f"objects left in the bucket: {result['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _note(length: int) -> str:
    """Clinical-looking text of exactly ``length`` characters."""
    reps = length // len(_SENTENCE) + 1
    return (_SENTENCE * reps)[:length]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartMedicalCodingJob refuses text one character past its 100,000-character limit with
    ValidationException naming the limit, and writes nothing under the job's output path.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-troubleshooting.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mctl-").lower()

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    created = ch.create_domain(name=ctx.unique_name("sim2real-mctl-dom-"), tags={"sim2real": CHECK})
    domain_id = created["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: ch.delete_domain(domainId=d),
                             "ResourceNotFoundException"))

    domain = ch.get_domain(domainId=domain_id)
    assert domain["domainId"] == domain_id, (
        f"GetDomain answered for {domain['domainId']!r}, not the domain just created"
    )

    text = _note(_TEXT_LIMIT + 1)
    assert len(text) == _TEXT_LIMIT + 1, f"built {len(text)} characters, wanted {_TEXT_LIMIT + 1}"
    prefix = "over-limit/"
    marker = f"{prefix}listing-probe"
    s3.put_object(Bucket=bucket, Key=marker, Body=b"probe")
    seen = s3.list_objects_v2(Bucket=bucket, Prefix=prefix)
    assert [item["Key"] for item in seen.get("Contents", [])] == [marker], (
        f"listing under the output path did not show the object just written: {seen!r}"
    )
    s3.delete_object(Bucket=bucket, Key=marker)

    got = _refusal(lambda: ch.start_medical_coding_job(
        domainId=domain_id,
        text=text,
        encounterContext={"encounterType": "IN_PERSON", "encounterReason": "Wellness review"},
        patientContext={"sex": "UNKNOWN", "status": "ESTABLISHED"},
        outputDataConfig={"s3OutputPath": f"s3://{bucket}/{prefix}"},
        clientToken=ctx.unique_name("sim2real-mctl-tok-"),
    ))
    want = ("ValidationException",
            f"Text field exceeds maximum length of {_TEXT_LIMIT} characters")
    assert got == want, f"refusal was {got!r}, expected {want!r}"

    written = s3.list_objects_v2(Bucket=bucket, Prefix=prefix)
    keys = [item["Key"] for item in written.get("Contents", [])]
    assert keys == [], f"a refused job wrote {len(keys)} object(s) under its output path: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
