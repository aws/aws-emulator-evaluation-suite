"""deploy-cfn-s3-template-findinmap-drives-deployed-queue."""

from __future__ import annotations

import time
import urllib.parse
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-s3-template-findinmap-drives-deployed-queue"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-findinmap-stage-region-queue.yaml"

#: The template's mapping rows, restated so the template is not graded against itself.
STAGE_CONFIG = {"alpha": ("bronze", "31"), "beta": ("silver", "47"), "gamma": ("gold", "63")}
REGION_MAP = {"us-east-1": ("4", "4096"), "us-west-2": ("6", "8192")}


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
    """A template fetched from S3 has its nested Fn::FindInMap lookups (keyed by a parameter, by
    AWS::Region, and inside Fn::Sub) evaluated, and the mapped values are in force on the queue.
    """
    region = ctx.region
    assert region in REGION_MAP, (
        f"this check's RegionMap covers {sorted(REGION_MAP)!r}; it was run in {region!r}, where a "
        f"FindInMap on AWS::Region has no row and the stack would fail for a reason that is not "
        f"a fidelity gap"
    )
    stage = "beta"
    want_tier, want_visibility = STAGE_CONFIG[stage]
    want_delay, want_max_size = REGION_MAP[region]

    s3 = ctx.client("s3")
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    bucket = _make_bucket(ctx, s3)
    key = "cfn-templates/" + TEMPLATE
    s3.put_object(Bucket=bucket, Key=key,
                  Body=(DEPLOYMENTS / TEMPLATE).read_bytes(), ContentType="text/yaml")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=key))
    # CloudFormation reads TemplateURL as an S3 URL in the stack's region on every target; the client
    # endpoint is not an S3 host on a deployed emulator, so the URL never names it.
    template_url = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}"

    prefix = ctx.unique_name("sim2real-scn-q-")
    stack = ctx.unique_name("sim2real-scn-stk-")

    def _destroy_stack() -> None:
        _delete_stack_and_wait(cf, stack)

    # BEFORE the apply. A check killed mid-create otherwise strands the stack, and the next
    # check's creates then race a half-deleted one.
    ctx.on_cleanup(_destroy_stack)

    cf.create_stack(
        StackName=stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=template_url,
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix},
                    {"ParameterKey": "Stage", "ParameterValue": stage}],
    )
    created = _wait_terminal(cf, stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack from an S3 TemplateURL reached {created['StackStatus']!r} "
        f"({created.get('StackStatusReason')!r}); expected CREATE_COMPLETE"
    )

    outputs = {o["OutputKey"]: o["OutputValue"] for o in created.get("Outputs", [])}
    assert outputs.get("MappedTier") == want_tier, (
        f"Fn::FindInMap[StageConfig, {stage}, Tier] resolved to {outputs.get('MappedTier')!r} in "
        f"Outputs, expected {want_tier!r}"
    )
    queue_url = outputs.get("QueueUrl") or ""
    # Parsed structurally rather than by string surgery: the URL form varies (path style, a
    # region-qualified host) and only the scheme and a non-empty path are guaranteed.
    parsed = urllib.parse.urlparse(queue_url)
    assert parsed.scheme == "https" and parsed.path not in ("", "/"), (
        f"the stack's QueueUrl output is {queue_url!r} (scheme {parsed.scheme!r}, path "
        f"{parsed.path!r}); a deployed SQS queue's Ref must resolve to an https queue URL. Outputs "
        f"were {outputs!r}"
    )

    # 1. the nested Fn::Sub + Fn::FindInMap reached the queue's PHYSICAL NAME.
    want_name = f"{prefix}-{want_tier}"
    assert outputs.get("QueueName") == want_name, (
        f"the queue name is {outputs.get('QueueName')!r}; Fn::Sub with a FindInMap in its "
        f"substitution map must produce {want_name!r}"
    )
    assert queue_url.rsplit("/", 1)[-1] == want_name, (
        f"the deployed queue URL {queue_url!r} does not end in the mapped name {want_name!r}"
    )

    # 2. the mapped values reached the deployed resource, keyed by the PARAMETER and by the REGION.
    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]
    assert attrs.get("VisibilityTimeout") == want_visibility, (
        f"VisibilityTimeout on the deployed queue is {attrs.get('VisibilityTimeout')!r}; "
        f"FindInMap[StageConfig, {stage}, VisibilityTimeout] is {want_visibility!r}"
    )
    assert attrs.get("DelaySeconds") == want_delay, (
        f"DelaySeconds on the deployed queue is {attrs.get('DelaySeconds')!r}; "
        f"FindInMap[RegionMap, {region}, DelaySeconds] is {want_delay!r}"
    )
    assert attrs.get("MaximumMessageSize") == want_max_size, (
        f"MaximumMessageSize on the deployed queue is {attrs.get('MaximumMessageSize')!r}; "
        f"FindInMap[RegionMap, {region}, MaximumMessageSize] is {want_max_size!r}"
    )

    # 3. deploy-then-FUNCTIONAL: the mapped DelaySeconds is a real server-side barrier.
    sqs.send_message(QueueUrl=queue_url, MessageBody="findinmap-payload")
    immediate = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=0,
                                    MaxNumberOfMessages=1).get("Messages") or []
    assert immediate == [], (
        f"a message sent to a queue whose mapped DelaySeconds is {want_delay}s was visible "
        f"immediately: {[m['MessageId'] for m in immediate]!r}. The mapped delay is not in force"
    )
    first = _poll_until(lambda: (sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=2,
                                                    MaxNumberOfMessages=1).get("Messages") or []),
                        lambda ms: bool(ms), timeout_s=90.0, interval_s=1.0,
                        description=f"the delayed message becoming visible on {want_name}")
    handle = first[0]["ReceiptHandle"]
    message_id = first[0]["MessageId"]

    # 4. and the mapped VisibilityTimeout is in force: the in-flight message stays hidden...
    during = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=1,
                                 MaxNumberOfMessages=1).get("Messages") or []
    assert during == [], (
        f"an in-flight message reappeared inside the mapped VisibilityTimeout of "
        f"{want_visibility}s: {[m['MessageId'] for m in during]!r}"
    )
    # ... and REPAIRING the one thing that suppressed it brings it straight back, which is what
    # makes the step above a check rather than a coincidence about polling luck.
    sqs.change_message_visibility(QueueUrl=queue_url, ReceiptHandle=handle, VisibilityTimeout=0)
    back = _poll_until(lambda: (sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=2,
                                                    MaxNumberOfMessages=1).get("Messages") or []),
                       lambda ms: bool(ms), timeout_s=60.0, interval_s=1.0,
                       description="the same message after its visibility timeout was zeroed")
    assert back[0]["MessageId"] == message_id, (
        f"zeroing the visibility timeout returned {back[0]['MessageId']!r}, not the message that "
        f"was in flight ({message_id!r})"
    )
    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=back[0]["ReceiptHandle"])


_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
             "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED",
             "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"}


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _describe(cf, stack):
    """DescribeStacks for one stack, or None when it no longer exists."""
    try:
        return cf.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError:
        return None


def _wait_terminal(cf, stack, *, timeout_s=900.0, interval_s=5.0):
    """Poll to a terminal stack status and return the stack."""
    def probe():
        return _describe(cf, stack)
    return _poll_until(probe, lambda s: s is not None and s["StackStatus"] in _TERMINAL,
                       timeout_s=timeout_s, interval_s=interval_s,
                       description=f"stack {stack} reaching a terminal status")


def _delete_stack_and_wait(cf, stack) -> None:
    """Delete the stack and wait for DELETE_COMPLETE, raising if it fails or times out.

    delete_stack returns immediately; not waiting races later creates against a half-deleted one.
    """
    try:
        cf.delete_stack(StackName=stack)
    except ClientError as exc:
        raise RuntimeError(
            f"delete_stack({stack}) raised {exc.response['Error'].get('Code')!r}"
        ) from exc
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
            raise RuntimeError(
                f"stack {stack} is DELETE_FAILED: {s.get('StackStatusReason')!r}"
            )
        time.sleep(5.0)
    raise RuntimeError(
        f"stack {stack} did not reach DELETE_COMPLETE within 900s (last={last!r})"
    )


def _make_bucket(ctx, s3) -> str:
    """Create a prefixed bucket in ctx.region and register the emptying delete."""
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
                    failed = s3.delete_objects(Bucket=name, Delete={"Objects": stale}).get("Errors")
                    if failed:
                        raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            teardown_code = exc.response.get("Error", {}).get("Code", "")
            if teardown_code not in ("NoSuchBucket",):
                raise RuntimeError(
                    f"bucket {name} not deleted: {exc.response['Error'].get('Code')!r}"
                ) from exc

    ctx.on_cleanup(_drop_bucket)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
