"""template-url-object-over-size-limit-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-url-object-over-size-limit-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation"]


_LIMIT = 1_000_000
_TOO_BIG = "Template may not exceed 1000000 bytes in size."


def _expect_error(fn, want):
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected {want!r} but the call succeeded: {result!r}")


def _delete_if_created(cf, stack):
    """Delete the stack a wrongly accepted CreateStack would have made."""
    try:
        stack_id = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return
        raise
    cf.delete_stack(StackName=stack_id)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _padded_template(size):
    """A one-handle template of exactly ``size`` bytes, padded inside its Metadata string."""
    head = ('{"Resources":{"Handle":{"Type":"AWS::CloudFormation::WaitConditionHandle",'
            '"Metadata":{"Pad":"')
    tail = '"}}}}'
    body = head + "a" * (size - len(head) - len(tail)) + tail
    assert len(body.encode()) == size, f"built {len(body.encode())} bytes, wanted {size}"
    json.loads(body)
    return body


def _make_bucket(ctx, s3, name):
    """Create the check's own bucket; cleanup empties it and deletes it."""
    kw = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kw)

    def _drop():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateTemplate and CreateStack refuse a TemplateURL object one byte over 1,000,000 bytes.

    The same template at exactly 1,000,000 bytes validates, and the refused create leaves no stack.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfnurl-")
    _make_bucket(ctx, s3, bucket)

    at_limit, over = "at-limit.json", "over-limit.json"
    s3.put_object(Bucket=bucket, Key=at_limit, Body=_padded_template(_LIMIT).encode())
    s3.put_object(Bucket=bucket, Key=over, Body=_padded_template(_LIMIT + 1).encode())
    base = f"https://{bucket}.s3.{ctx.region}.amazonaws.com"
    at_url = ctx.s3_object_url(f"{base}/{at_limit}", bucket, at_limit)
    over_url = ctx.s3_object_url(f"{base}/{over}", bucket, over)

    # Positive control: the same bucket and template shape at exactly the limit is accepted.
    ok = cf.validate_template(TemplateURL=at_url)
    assert ok.get("Parameters") == [], f"at-limit template validated as {ok!r}"

    _expect_error(lambda: cf.validate_template(TemplateURL=over_url),
                  ("ValidationError", _TOO_BIG))
    stack = ctx.unique_name("sim2real-cfnurl-stack-")
    ctx.on_cleanup(lambda: _delete_if_created(cf, stack))
    _expect_error(lambda: cf.create_stack(StackName=stack, TemplateURL=over_url,
                                          Tags=[{"Key": "sim2real", "Value": stack}]),
                  ("ValidationError", _TOO_BIG))
    # The refused CreateStack left no stack behind.
    _expect_error(lambda: cf.describe_stacks(StackName=stack),
                  ("ValidationError", f"Stack with id {stack} does not exist"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
