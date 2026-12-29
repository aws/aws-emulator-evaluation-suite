"""update-stack-template-url-object-one-byte-over-1mb-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-template-url-object-one-byte-over-1mb-rejected"
GROUP = "template-limits"
SERVICES = ["cloudformation", "s3"]

_LIMIT = 1_000_000

_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _revision(stage: str, size: int = 0) -> dict:
    """A one-handle template whose output names ``stage``; a non-zero ``size`` pads it to that many bytes."""

    def compose(filler: str) -> dict:
        handle = {"Type": "AWS::CloudFormation::WaitConditionHandle"}
        if filler:
            handle["Metadata"] = {"Ballast": filler}
        return {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Anchor": handle},
            "Outputs": {"Stage": {"Value": stage}},
        }

    def length(doc: dict) -> int:
        return len(_encode(doc))

    if not size:
        return compose("")
    # The Metadata key itself costs bytes, so measure with a one-character filler.
    doc = compose("w" * (size - length(compose("w")) + 1))
    assert length(doc) == size, f"built a {length(doc)}-byte template, wanted {size}"
    return doc


def _encode(doc: dict) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode("ascii")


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


def _await_terminal(ctx, cfn, stack: str, budget_s: float = 600.0) -> str | None:
    """Poll until the stack reaches a terminal status or is gone."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 60)))
    while True:
        status = _status(cfn, stack)
        if status is None or status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack} still {status!r} at the deadline")
        time.sleep(2)


def _delete_stack(ctx, cfn, stack: str) -> None:
    if _status(cfn, stack) is None:
        return
    cfn.delete_stack(StackName=stack)
    final = _await_terminal(ctx, cfn, stack)
    if final not in (None, "DELETE_COMPLETE"):
        raise AssertionError(f"stack {stack} ended {final!r} instead of being deleted")


def _empty_and_delete_bucket(s3, bucket: str, keys: list[str]) -> None:
    try:
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _outputs(cfn, stack: str) -> dict:
    described = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in described.get("Outputs", [])}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStack refuses an S3 template one byte over 1,000,000 bytes and leaves the stack and its
    template as they were, then applies a template of exactly 1,000,000 bytes from the same bucket.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html"""
    s3 = ctx.client("s3")
    cfn = ctx.client("cloudformation")
    bucket = ctx.unique_name("sim2real-behav-cfnus-").lower()
    stack = ctx.unique_name("sim2real-behav-cfnus-")
    keys = ["revision-at-limit.json", "revision-over-limit.json"]

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket, keys))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    original = _revision("original")
    at_limit = _revision("at-limit", _LIMIT)
    over_limit = _revision("over-limit", _LIMIT + 1)
    s3.put_object(Bucket=bucket, Key=keys[0], Body=_encode(at_limit))
    s3.put_object(Bucket=bucket, Key=keys[1], Body=_encode(over_limit))
    at_url, over_url = (f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{k}" for k in keys)

    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(original), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, stack))
    first = _await_terminal(ctx, cfn, stack)
    assert first == "CREATE_COMPLETE", f"the starting stack ended {first!r}"

    got = _refusal(lambda: cfn.update_stack(StackName=stack, TemplateURL=over_url))
    want = ("ValidationError", f"Template may not exceed {_LIMIT} bytes in size.")
    assert got == want, f"UpdateStack from the over-limit object: expected {want!r}, got {got!r}"
    after_refusal = _status(cfn, stack)
    assert after_refusal == "CREATE_COMPLETE", f"the refused update moved the stack to {after_refusal!r}"
    kept = cfn.get_template(StackName=stack)["TemplateBody"]
    assert kept == original, f"the refused update changed the stored template to {str(kept)[:200]!r}"
    assert _outputs(cfn, stack) == {"Stage": "original"}, "the refused update changed the outputs"

    cfn.update_stack(StackName=stack, TemplateURL=at_url)
    final = _await_terminal(ctx, cfn, stack)
    assert final == "UPDATE_COMPLETE", f"the at-limit update ended {final!r}"
    outputs = _outputs(cfn, stack)
    assert outputs == {"Stage": "at-limit"}, f"after the at-limit update the outputs are {outputs!r}"
    stored = cfn.get_template(StackName=stack)["TemplateBody"]
    assert stored == at_limit, (
        f"GetTemplate does not return the 1,000,000-byte revision: a {type(stored).__name__} "
        f"of {len(json.dumps(stored, separators=(',', ':')))} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
