"""deploy-cfn-stack-update-to-unmapped-stage-rejected."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stack-update-to-unmapped-stage-rejected"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-findinmap-stable-name-queue.yaml"
STAGE_VISIBILITY = {"alpha": "31", "beta": "47", "gamma": "63"}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateStack whose Stage value is outside AllowedValues on a stack that already exists must
    be refused ValidationError with the live stack and the live queue left exactly as they were, and
    a legal update must then still succeed against that same stack.
    """
    s3 = ctx.client("s3")
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    bucket = _make_bucket(ctx, s3)
    key = "cfn-templates/" + TEMPLATE
    s3.put_object(Bucket=bucket, Key=key,
                  Body=(DEPLOYMENTS / TEMPLATE).read_bytes(), ContentType="text/yaml")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=key))
    url = _object_url(ctx, bucket, key)

    prefix = ctx.unique_name("sim2real-scn-q-")
    stack = ctx.unique_name("sim2real-scn-stk-rej-")

    def _destroy_stack() -> None:
        _delete_stack_and_wait(cf, stack)

    ctx.on_cleanup(_destroy_stack)

    # Full setup: a healthy stack at a legal stage.
    cf.create_stack(
        StackName=stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=url,
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix},
                    {"ParameterKey": "Stage", "ParameterValue": "alpha"}],
    )
    created = _wait_terminal(cf, stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"setup stack reached {created['StackStatus']!r} ({created.get('StackStatusReason')!r})"
    )
    queue_url = {o["OutputKey"]: o["OutputValue"]
                 for o in created.get("Outputs", [])}["QueueUrl"]
    before = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]
    assert before.get("VisibilityTimeout") == STAGE_VISIBILITY["alpha"], (
        f"setup queue has VisibilityTimeout {before.get('VisibilityTimeout')!r}, expected "
        f"{STAGE_VISIBILITY['alpha']!r}"
    )

    # Break exactly ONE thing: a Stage value that has no row in StageConfig and is not in
    # AllowedValues. Everything else about the update is identical to the legal one below.
    code, message = _error(lambda: cf.update_stack(
        StackName=stack,
        TemplateURL=url,
        Parameters=[{"ParameterKey": "NamePrefix", "UsePreviousValue": True},
                    {"ParameterKey": "Stage", "ParameterValue": "delta"}],
    ))
    expected = ("ValidationError", "Parameter 'Stage' must be one of AllowedValues")
    assert (code, message) == expected, (
        f"UpdateStack with Stage='delta': expected {expected!r}, got {(code, message)!r}"
    )

    # The effect is ABSENT, on both planes.
    after_reject = _describe(cf, stack)
    assert after_reject is not None, f"the rejected update deleted the stack {stack!r}"
    assert after_reject["StackStatus"] == "CREATE_COMPLETE", (
        f"a refused UpdateStack moved the stack to {after_reject['StackStatus']!r}; a validation "
        f"refusal must not start an update at all"
    )
    still = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]
    assert still.get("VisibilityTimeout") == STAGE_VISIBILITY["alpha"], (
        f"a refused UpdateStack changed the live queue's VisibilityTimeout to "
        f"{still.get('VisibilityTimeout')!r}; it must still be {STAGE_VISIBILITY['alpha']!r}"
    )
    assert still.get("CreatedTimestamp") == before.get("CreatedTimestamp"), (
        f"a refused UpdateStack recreated the queue: CreatedTimestamp moved from "
        f"{before.get('CreatedTimestamp')!r} to {still.get('CreatedTimestamp')!r}"
    )

    # Positive control IN THIS FILE: change only the value, keep everything else, and the same
    # UpdateStack must now succeed. Without this, a stack wedged into an unupdatable state would
    # also "pass" every assertion above.
    cf.update_stack(
        StackName=stack,
        TemplateURL=url,
        Parameters=[{"ParameterKey": "NamePrefix", "UsePreviousValue": True},
                    {"ParameterKey": "Stage", "ParameterValue": "beta"}],
    )
    updated = _wait_terminal(cf, stack)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"the control update reached {updated['StackStatus']!r} "
        f"({updated.get('StackStatusReason')!r}); a legal Stage must still be applicable after a "
        f"refused one"
    )
    control = sqs.get_queue_attributes(QueueUrl=queue_url,
                                      AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert control.get("VisibilityTimeout") == STAGE_VISIBILITY["beta"], (
        f"after the control update the queue's VisibilityTimeout is "
        f"{control.get('VisibilityTimeout')!r}, expected {STAGE_VISIBILITY['beta']!r}"
    )


_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
             "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED",
             "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"}


class _UnexpectedSuccess(Exception):
    """The call under test did not raise. Never confusable with an error code."""


def _error(fn) -> tuple[str, str]:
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


def _delete_stack_and_wait(cf, stack) -> None:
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
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                stale = ([{"Key": v["Key"], "VersionId": v["VersionId"]}
                          for v in page.get("Versions") or []]
                         + [{"Key": m["Key"], "VersionId": m["VersionId"]}
                            for m in page.get("DeleteMarkers") or []])
                if stale:
                    s3.delete_objects(Bucket=name, Delete={"Objects": stale})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                return
            raise

    ctx.on_cleanup(_drop_bucket)
    return name


def _object_url(ctx, bucket: str, key: str) -> str:
    """The object's path-style S3 URL CloudFormation reads the template from."""
    return ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{key}", bucket, key)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
