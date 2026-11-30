"""deploy-cfn-stack-update-remaps-stage-in-place."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stack-update-remaps-stage-in-place"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-findinmap-stable-name-queue.yaml"
STAGE_VISIBILITY = {"alpha": "31", "beta": "47", "gamma": "63"}
STAGE_TIER = {"alpha": "bronze", "beta": "silver", "gamma": "gold"}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Changing only the Stage parameter must re-evaluate the mapping and update the live queue in
    place: the physical resource keeps its identity and its enqueued message, and only the mapped
    attribute changes.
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
    stack = ctx.unique_name("sim2real-scn-stk-upd-")

    def _destroy_stack() -> None:
        _delete_stack_and_wait(cf, stack)

    ctx.on_cleanup(_destroy_stack)

    cf.create_stack(
        StackName=stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=url,
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix},
                    {"ParameterKey": "Stage", "ParameterValue": "alpha"}],
    )
    created = _wait_terminal(cf, stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack reached {created['StackStatus']!r} ({created.get('StackStatusReason')!r})"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in created.get("Outputs", [])}
    queue_url = outputs["QueueUrl"]
    before_id = cf.describe_stack_resource(
        StackName=stack, LogicalResourceId="StableQueue")["StackResourceDetail"]["PhysicalResourceId"]
    before_attrs = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]
    assert before_attrs.get("VisibilityTimeout") == STAGE_VISIBILITY["alpha"], (
        f"before the update the mapped VisibilityTimeout is "
        f"{before_attrs.get('VisibilityTimeout')!r}, expected {STAGE_VISIBILITY['alpha']!r}"
    )
    before_created_at = before_attrs.get("CreatedTimestamp")
    assert "CreatedTimestamp" in before_attrs, (
        f"the deployed queue reports no CreatedTimestamp, so a replacement across the update would "
        f"be undetectable. Attributes present: {sorted(before_attrs)!r}"
    )

    # A message enqueued BEFORE the update. Its survival is what distinguishes an in-place
    # SetQueueAttributes from a delete-and-recreate that reports the same UPDATE_COMPLETE.
    sent = sqs.send_message(QueueUrl=queue_url, MessageBody="survives-the-update")["MessageId"]

    cf.update_stack(
        StackName=stack,
        TemplateURL=url,
        Parameters=[{"ParameterKey": "NamePrefix", "UsePreviousValue": True},
                    {"ParameterKey": "Stage", "ParameterValue": "gamma"}],
    )
    updated = _wait_terminal(cf, stack)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"the stage remap reached {updated['StackStatus']!r} "
        f"({updated.get('StackStatusReason')!r}); expected UPDATE_COMPLETE"
    )

    # 1. the mapping was re-evaluated against the NEW parameter value.
    updated_outputs = {o["OutputKey"]: o["OutputValue"] for o in updated.get("Outputs", [])}
    assert updated_outputs.get("MappedTier") == STAGE_TIER["gamma"], (
        f"after the remap Outputs.MappedTier is {updated_outputs.get('MappedTier')!r}, expected "
        f"{STAGE_TIER['gamma']!r}"
    )
    after_attrs = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]
    assert after_attrs.get("VisibilityTimeout") == STAGE_VISIBILITY["gamma"], (
        f"after the remap the queue's VisibilityTimeout is "
        f"{after_attrs.get('VisibilityTimeout')!r}, expected {STAGE_VISIBILITY['gamma']!r}"
    )

    # 2. NO replacement: same logical resource, same physical id, same URL, same creation time.
    after_id = cf.describe_stack_resource(
        StackName=stack, LogicalResourceId="StableQueue")["StackResourceDetail"]["PhysicalResourceId"]
    assert after_id == before_id, (
        f"the queue's PhysicalResourceId changed from {before_id!r} to {after_id!r} — an updatable "
        f"property was applied by REPLACING the resource"
    )
    assert updated_outputs.get("QueueUrl") == queue_url, (
        f"the stack's QueueUrl output changed from {queue_url!r} to "
        f"{updated_outputs.get('QueueUrl')!r} across an in-place update"
    )
    assert after_attrs.get("CreatedTimestamp") == before_created_at, (
        f"CreatedTimestamp moved from {before_created_at!r} to "
        f"{after_attrs.get('CreatedTimestamp')!r} — the queue was recreated, not updated"
    )

    # 3. and the region-keyed properties, which the update did not touch, are unchanged.
    for attr in ("DelaySeconds", "MaximumMessageSize"):
        assert after_attrs.get(attr) == before_attrs.get(attr), (
            f"{attr} changed from {before_attrs.get(attr)!r} to {after_attrs.get(attr)!r} across "
            f"an update that only altered the Stage parameter"
        )

    # 4. the data plane survived: the pre-update message is still deliverable.
    got = _poll_until(
        lambda: (sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=2,
                                     MaxNumberOfMessages=1).get("Messages") or []),
        lambda ms: bool(ms), timeout_s=120.0, interval_s=1.0,
        description="the pre-update message after an in-place stack update")
    assert got[0]["MessageId"] == sent, (
        f"received {got[0]['MessageId']!r}, expected the message enqueued before the update "
        f"({sent!r}) — the queue's contents did not survive"
    )
    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=got[0]["ReceiptHandle"])


_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
             "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED",
             "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"}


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
