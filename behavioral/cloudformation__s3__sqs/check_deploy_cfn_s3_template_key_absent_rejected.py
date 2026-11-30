"""deploy-cfn-s3-template-key-absent-rejected."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-s3-template-key-absent-rejected"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-findinmap-stage-region-queue.yaml"
STAGE_CONFIG = {"alpha": ("bronze", "31"), "beta": ("silver", "47"), "gamma": ("gold", "63")}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A TemplateURL naming an S3 key that was never uploaded is rejected synchronously with the
    exact message naming the missing bucket and key; nothing is created, and the same URL with
    the real key must still deploy."""
    s3 = ctx.client("s3")
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    bucket = _make_bucket(ctx, s3)
    key = "cfn-templates/" + TEMPLATE
    s3.put_object(Bucket=bucket, Key=key,
                  Body=(DEPLOYMENTS / TEMPLATE).read_bytes(), ContentType="text/yaml")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=key))
    good_url = _object_url(ctx, bucket, key)

    # Full setup is in place. Break exactly ONE thing: the key in the URL.
    absent_key = key + ".not-uploaded"
    listed = {o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
              for o in (page.get("Contents") or [])}
    assert absent_key not in listed, (
        f"the negative's premise is broken: {absent_key!r} exists in {bucket!r}; listing was "
        f"{sorted(listed)!r}"
    )
    bad_url = _object_url(ctx, bucket, absent_key)

    prefix = ctx.unique_name("sim2real-scn-q-")
    bad_stack = ctx.unique_name("sim2real-scn-stk-bad-")
    good_prefix = ctx.unique_name("sim2real-scn-q-ok-")
    good_stack = ctx.unique_name("sim2real-scn-stk-ok-")

    def _destroy_stack() -> None:
        # Both names, registered BEFORE any create. The rejected create is EXPECTED to create
        # nothing — but if the target wrongly accepts it the stack exists, and a teardown registered
        # after the assertion would never run.
        for name in (bad_stack, good_stack):
            _delete_stack_and_wait(cf, name)

    ctx.on_cleanup(_destroy_stack)

    code, message = _error(lambda: cf.create_stack(
        StackName=bad_stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=bad_url,
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix},
                    {"ParameterKey": "Stage", "ParameterValue": "beta"}],
    ))
    assert code == "ValidationError", (
        f"CreateStack against a TemplateURL whose key does not exist returned {code!r}; real AWS "
        f"rejects it synchronously with ValidationError"
    )
    want_message = f"S3 object does not exist. Bucket: {bucket}, Key: {absent_key}. Error: NoSuchKey"
    assert message == want_message, (
        f"the rejection message was {message!r}, expected {want_message!r}"
    )

    # The effect is ABSENT: no stack shell, and no queue.
    assert _describe(cf, bad_stack) is None, (
        f"a rejected CreateStack left a stack behind: {bad_stack!r} is describable"
    )
    leaked = [u for u in _all_queue_urls(sqs) if u.rsplit("/", 1)[-1].startswith(prefix)]
    assert leaked == [], (
        f"a rejected CreateStack created queues anyway: {leaked!r}"
    )

    # Positive control IN THIS FILE: only the key was wrong, so the real key must deploy.
    cf.create_stack(
        StackName=good_stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=good_url,
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": good_prefix},
                    {"ParameterKey": "Stage", "ParameterValue": "beta"}],
    )
    created = _wait_terminal(cf, good_stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the control stack reached {created['StackStatus']!r} "
        f"({created.get('StackStatusReason')!r}); the only difference from the rejected call was "
        f"the S3 key, so it must succeed"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in created.get("Outputs", [])}
    want_tier, want_visibility = STAGE_CONFIG["beta"]
    assert outputs.get("QueueName") == f"{good_prefix}-{want_tier}", (
        f"the control queue is named {outputs.get('QueueName')!r}, expected "
        f"{good_prefix + '-' + want_tier!r}"
    )
    attrs = sqs.get_queue_attributes(QueueUrl=outputs["QueueUrl"],
                                     AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert attrs.get("VisibilityTimeout") == want_visibility, (
        f"the control queue's mapped VisibilityTimeout is {attrs.get('VisibilityTimeout')!r}, "
        f"expected {want_visibility!r}"
    )


_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
             "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED",
             "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"}


class _UnexpectedSuccess(Exception):
    """The call under test did not raise. Never confusable with an error code."""


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises. Raises if it unexpectedly SUCCEEDS.

    Returning a falsy sentinel here would turn the strongest possible signal — an emulator
    accepting input real AWS rejects — into something that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise _UnexpectedSuccess(
        "the call under test succeeded; real AWS rejects it, so accepting it is the finding"
    )


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _describe(cf, stack):
    try:
        return cf.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError:
        return None


def _wait_terminal(cf, stack, *, timeout_s=900.0, interval_s=5.0):
    return _poll_until(lambda: _describe(cf, stack),
                       lambda s: s is not None and s["StackStatus"] in _TERMINAL,
                       timeout_s=timeout_s, interval_s=interval_s,
                       description=f"stack {stack} reaching a terminal status")


def _all_queue_urls(sqs) -> list[str]:
    """Every queue URL in the account/region, paginated — the account is shared."""
    urls: list[str] = []
    for page in sqs.get_paginator("list_queues").paginate():
        urls += page.get("QueueUrls") or []
    return urls


def _delete_stack_and_wait(cf, stack) -> None:
    # DeleteStack on a stack name that never existed is idempotent on real AWS: it succeeds
    # rather than raising, so a real ClientError here is a genuine teardown failure.
    cf.delete_stack(StackName=stack)
    deadline = time.monotonic() + 900.0
    last = None
    while time.monotonic() < deadline:
        s = _describe(cf, stack)
        if s is None:
            return
        last = s["StackStatus"]
        if last == "DELETE_COMPLETE":
            return
        if last == "DELETE_FAILED":
            raise AssertionError(f"stack {stack} is DELETE_FAILED: {s.get('StackStatusReason')!r}")
        time.sleep(5.0)
    raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE within 900s (last={last!r})")


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-tpl-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=kwargs["Bucket"], Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def _drop_bucket() -> None:
        # The bucket was just created above, so a failure deleting it is a genuine leak, not a
        # pre-existing or concurrently-removed resource to shrug off.
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            stale = ([{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions") or []]
                     + [{"Key": m["Key"], "VersionId": m["VersionId"]}
                        for m in page.get("DeleteMarkers") or []])
            if stale:
                s3.delete_objects(Bucket=name, Delete={"Objects": stale})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_drop_bucket)
    return name


def _object_url(ctx, bucket: str, key: str) -> str:
    """The object's path-style S3 URL CloudFormation reads the template from."""
    return ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{key}", bucket, key)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
