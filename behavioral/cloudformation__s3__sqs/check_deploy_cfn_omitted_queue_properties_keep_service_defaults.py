"""deploy-cfn-omitted-queue-properties-keep-service-defaults."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-omitted-queue-properties-keep-service-defaults"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-findinmap-minimal-queue.yaml"

#: Measured on real AWS (us-west-2, 2026-09) for a queue created from a template that declares only
#: QueueName and VisibilityTimeout. A default that is WRONG changes runtime behaviour while the
#: stack still reports CREATE_COMPLETE.
#:
#: MaximumMessageSize is 1048576, NOT the 262144 that most documentation and most emulator defaults
#: still carry: SQS raised the maximum message size to 1 MiB and the default moved with it. Measured,
#: not copied — the first draft of this check asserted 262144 and FAILED against real AWS. An
#: emulator pinned to 262144 will now reject a 300 KiB message real AWS accepts.
EXPECTED_DEFAULTS = {
    "DelaySeconds": "0",
    "MessageRetentionPeriod": "345600",
    "MaximumMessageSize": "1048576",
    "ReceiveMessageWaitTimeSeconds": "0",
}

#: Attributes SQS reports only when they were configured. An omission that the front-end
#: "helpfully" materialises is the strongest of the four round-trip claims, because the resource
#: then looks correct and behaves differently.
MUST_BE_ABSENT = ("FifoQueue", "ContentBasedDeduplication", "KmsMasterKeyId", "RedrivePolicy",
                  "RedriveAllowPolicy", "Policy", "DeduplicationScope", "FifoThroughputLimit")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A template that declares only two queue properties must produce a queue carrying the
    service's documented defaults for the rest — not carrying keys for the properties nobody
    configured, and with the default actually in force, not merely reported.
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
    stack = ctx.unique_name("sim2real-scn-stk-min-")

    def _destroy_stack() -> None:
        _delete_stack_and_wait(cf, stack)

    ctx.on_cleanup(_destroy_stack)

    cf.create_stack(
        StackName=stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=url,
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix},
                    {"ParameterKey": "Stage", "ParameterValue": "gamma"}],
    )
    created = _wait_terminal(cf, stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack reached {created['StackStatus']!r} ({created.get('StackStatusReason')!r})"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in created.get("Outputs", [])}
    queue_url = outputs["QueueUrl"]

    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]

    # The one property the template DID declare must be the mapped value — otherwise the defaults
    # below would be indistinguishable from a template that was never applied at all.
    assert attrs.get("VisibilityTimeout") == "63", (
        f"the declared, mapped VisibilityTimeout is {attrs.get('VisibilityTimeout')!r}; "
        f"FindInMap[StageConfig, gamma, VisibilityTimeout] is '63'"
    )
    assert outputs.get("QueueName") == f"{prefix}-min-gold", (
        f"the queue name is {outputs.get('QueueName')!r}, expected {prefix + '-min-gold'!r}"
    )

    # 1. every omitted property comes back as the DOCUMENTED default — present, not null, not absent.
    for name, want in sorted(EXPECTED_DEFAULTS.items()):
        assert name in attrs, (
            f"{name} is absent from GetQueueAttributes(All); an omitted property must come back as "
            f"its default {want!r}, not vanish. Keys present: {sorted(attrs)!r}"
        )
        assert attrs[name] == want, (
            f"{name} on a queue that never declared it is {attrs[name]!r}, expected the service "
            f"default {want!r}"
        )

    # 2. an omission stays an omission.
    materialised = [name for name in MUST_BE_ABSENT if name in attrs]
    assert materialised == [], (
        f"GetQueueAttributes(All) reports {materialised!r} for a queue whose template configured "
        f"none of them: {[(k, attrs[k]) for k in materialised]!r}. A front-end that fills these in "
        f"has changed runtime behaviour while still reporting CREATE_COMPLETE"
    )

    # 3. and the defaults are the ones actually in force, not merely reported: the queue accepts a
    #    message immediately (DelaySeconds really is 0) and it is visible on the first receive.
    sent = sqs.send_message(QueueUrl=queue_url, MessageBody="default-delay-is-zero")["MessageId"]
    got = _poll_until(
        lambda: (sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=1,
                                     MaxNumberOfMessages=1).get("Messages") or []),
        lambda ms: bool(ms), timeout_s=30.0, interval_s=1.0,
        description="an undelayed message on a queue whose DelaySeconds defaulted to 0")
    assert got[0]["MessageId"] == sent, (
        f"received {got[0]['MessageId']!r}, expected {sent!r}"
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
            if exc.response["Error"].get("Code") == "NoSuchBucket":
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
