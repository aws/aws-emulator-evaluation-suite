"""create-stack-template-url-object-one-byte-over-1mb-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-template-url-object-one-byte-over-1mb-rejected"
GROUP = "template-limits"
SERVICES = ["cloudformation", "s3"]

_LIMIT = 1_000_000

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _document(label: str, size: int) -> dict:
    """A template of exactly ``size`` JSON bytes whose one output reports ``label``."""

    def shaped(pad: str) -> dict:
        return {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle", "Metadata": {"Bulk": pad}}
            },
            "Outputs": {"Label": {"Value": label}},
        }

    def size_of(doc: dict) -> int:
        return len(json.dumps(doc, separators=(",", ":")).encode("ascii"))

    doc = shaped("q" * (size - size_of(shaped(""))))
    assert size_of(doc) == size, f"built a {size_of(doc)}-byte template, wanted {size}"
    return doc


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _status(cfn, stack: str) -> str | None:
    """The stack's status, or None once no live stack has that name."""
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return None
        raise


def _settle(ctx, cfn, stack: str, budget_s: float = 600.0) -> str | None:
    """Poll until the stack reaches a terminal status or is gone."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 60)))
    while True:
        status = _status(cfn, stack)
        if status is None or status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack} still {status!r} at the deadline")
        time.sleep(2)


def _remove_stack(ctx, cfn, stack: str) -> None:
    if _status(cfn, stack) is None:
        return
    cfn.delete_stack(StackName=stack)
    final = _settle(ctx, cfn, stack)
    if final not in (None, "DELETE_COMPLETE"):
        raise AssertionError(f"stack {stack} ended {final!r} instead of being deleted")


def _drop_bucket(s3, bucket: str, keys: list[str]) -> None:
    try:
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses an S3 template one byte over 1,000,000 bytes and mints no stack, then
    creates the stack from a template of exactly 1,000,000 bytes and stores that template whole.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html"""
    s3 = ctx.client("s3")
    cfn = ctx.client("cloudformation")
    bucket = ctx.unique_name("sim2real-behav-cfncs-").lower()
    stack = ctx.unique_name("sim2real-behav-cfncs-")
    keys = ["fits.json", "spills.json"]

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket, keys))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    fits = _document("fits", _LIMIT)
    spills = _document("spills", _LIMIT + 1)
    for key, doc in zip(keys, (fits, spills)):
        s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(doc, separators=(",", ":")).encode("ascii"))
    fits_url, spills_url = (f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{k}" for k in keys)
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    # Registered before either create, so an unexpected acceptance is still deleted.
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack))

    got = _refusal(lambda: cfn.create_stack(StackName=stack, TemplateURL=spills_url, Tags=stack_tags))
    want = ("ValidationError", f"Template may not exceed {_LIMIT} bytes in size.")
    assert got == want, f"CreateStack from the over-limit object: expected {want!r}, got {got!r}"
    assert _status(cfn, stack) is None, "the refused CreateStack left a stack behind"

    cfn.create_stack(StackName=stack, TemplateURL=fits_url, Tags=stack_tags)
    final = _settle(ctx, cfn, stack)
    assert final == "CREATE_COMPLETE", f"the at-limit stack ended {final!r}"

    outputs = {o["OutputKey"]: o["OutputValue"] for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outputs == {"Label": "fits"}, f"the at-limit stack reports outputs {outputs!r}"
    stored = cfn.get_template(StackName=stack)["TemplateBody"]
    assert stored == fits, (
        f"GetTemplate does not return the 1,000,000-byte template: "
        f"{len(json.dumps(stored, separators=(',', ':')))} bytes of type {type(stored).__name__}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
