"""deploy-cfn-s3-template-findinmap-drives-queue-retention-and-visibility."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "deploy-cfn-s3-template-findinmap-drives-queue-retention-and-visibility"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-stage-region-mapped-queue.yaml"

#: The mapping rows the template declares, restated so the assertion is independent of the file. If
#: the two ever disagree the check fails loudly rather than grading the template against itself.
_STAGE_CONFIG = {
    "alpha": {"RetentionSeconds": "3600", "Tier": "bronze"},
    "beta": {"RetentionSeconds": "7200", "Tier": "silver"},
    "gamma": {"RetentionSeconds": "14400", "Tier": "gold"},
}
#: Region-pinned: these are the only two rows the deployed template's RegionMap declares, so the
#: check's own domain is these two regions, not an arbitrary pair.
_REGION_MAP = {"us-east-1": {"VisibilityTimeout": "41"}, "us-west-2": {"VisibilityTimeout": "53"}}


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
    """A template fetched from S3 has its Stage-keyed FindInMap drive MessageRetentionPeriod, its
    Region-keyed FindInMap drive VisibilityTimeout, and both resolve onto a queue that then enforces
    the mapped visibility window on an in-flight message rather than merely reporting it.
    """
    region = ctx.region
    assert region in _REGION_MAP, (
        f"the template's RegionMap covers {sorted(_REGION_MAP)!r}; this run is in {region!r}, where "
        f"an Fn::FindInMap on AWS::Region has no row and the stack would fail for a reason that is "
        f"not a fidelity gap"
    )
    stage = "beta"
    want_retention = _STAGE_CONFIG[stage]["RetentionSeconds"]
    want_tier = _STAGE_CONFIG[stage]["Tier"]
    want_visibility = _REGION_MAP[region]["VisibilityTimeout"]

    s3 = ctx.client("s3")
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    bucket = ctx.unique_name("sim2real-scn-cfntpl-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region whose CreateBucket must OMIT LocationConstraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=kwargs["Bucket"], Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))

    key = f"cfn-templates/{TEMPLATE}"
    body = (DEPLOYMENTS / TEMPLATE).read_bytes()
    assert b"Fn::FindInMap" in body or b"!FindInMap" in body, (
        f"{TEMPLATE} must actually use Fn::FindInMap for this check to grade anything"
    )
    s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="text/yaml")
    # CloudFormation reads TemplateURL as an S3 URL in the stack's region on every target; the client
    # endpoint is not an S3 host on a deployed emulator, so the URL never names it.
    template_url = f"https://{bucket}.s3.{region}.amazonaws.com/{key}"

    prefix = ctx.unique_name("sim2real-scn-mapq-")
    stack = ctx.unique_name("sim2real-scn-mapstk-")

    # Registered BEFORE the create. A check killed mid-create otherwise strands the stack, and the
    # next run of the suite then races a half-deleted one.
    ctx.on_cleanup(lambda: _delete_stack_and_wait(cf, stack))
    cf.create_stack(
        StackName=stack,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TemplateURL=template_url,
        Parameters=[
            {"ParameterKey": "Stage", "ParameterValue": stage},
            {"ParameterKey": "NamePrefix", "ParameterValue": prefix},
        ],
        OnFailure="DELETE",
    )
    described = _poll_until(
        ctx,
        lambda: cf.describe_stacks(StackName=stack)["Stacks"][0],
        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
        timeout_s=900.0,
        interval_s=2.0,
        description=f"stack {stack} reaches a terminal status",
    )
    assert described["StackStatus"] == "CREATE_COMPLETE", (
        f"stack {stack} ended {described['StackStatus']!r}: "
        f"{described.get('StackStatusReason', '<no reason>')}"
    )

    outputs = {o["OutputKey"]: o["OutputValue"] for o in described.get("Outputs") or []}
    assert sorted(outputs) == ["QueueArn", "QueueUrl"], (
        f"the stack must publish both outputs, published {sorted(outputs)!r}"
    )
    queue_url = outputs["QueueUrl"]

    # --- the Fn::Sub nested around a FindInMap produced the queue's NAME.
    assert queue_url.endswith(f"/{prefix}-{want_tier}"), (
        f"the queue url {queue_url!r} does not end in {prefix}-{want_tier!r}; Fn::Sub's substitution "
        f"map holds an Fn::FindInMap on StageConfig[{stage!r}].Tier and it did not resolve"
    )

    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]

    # --- the parameter-keyed lookup reached the deployed resource.
    assert attrs["MessageRetentionPeriod"] == want_retention, (
        f"MessageRetentionPeriod on the DEPLOYED queue is {attrs['MessageRetentionPeriod']!r}; "
        f"Fn::FindInMap on StageConfig[{stage!r}] says {want_retention!r}"
    )
    # --- the AWS::Region-keyed lookup reached it too, and resolved to THIS region's row.
    assert attrs["VisibilityTimeout"] == want_visibility, (
        f"VisibilityTimeout on the deployed queue is {attrs['VisibilityTimeout']!r}; RegionMap"
        f"[{region!r}] says {want_visibility!r}. The other row is "
        f"{[v['VisibilityTimeout'] for k, v in _REGION_MAP.items() if k != region]!r}, so a "
        f"pseudo-parameter resolved to the wrong region would show up here"
    )

    # --- the mapped VisibilityTimeout is not merely reported: it is a real server-side barrier.
    sent_id = sqs.send_message(QueueUrl=queue_url, MessageBody="mapped")["MessageId"]
    first = _poll_until(
        ctx,
        lambda: sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=2).get("Messages") or [],
        lambda msgs: len(msgs) == 1,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"queue {queue_url} returns the sent message",
    )
    assert first[0]["Body"] == "mapped", f"the deployed queue returned {first[0]['Body']!r}"
    assert first[0]["MessageId"] == sent_id, (
        f"the deployed queue returned message {first[0]['MessageId']!r}, not the one sent "
        f"({sent_id!r})"
    )
    handle = first[0]["ReceiptHandle"]

    # --- the in-flight message stays hidden from a second receive while the mapped
    #     VisibilityTimeout[region] holds...
    during = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=1).get("Messages") or []
    assert during == [], (
        f"an in-flight message reappeared inside the region-mapped VisibilityTimeout of "
        f"{want_visibility}s: {[m['MessageId'] for m in during]!r}"
    )
    # ... and REPAIRING the one thing that suppressed it brings the SAME message straight back,
    #     which is what makes the step above a check rather than a coincidence about polling luck.
    sqs.change_message_visibility(QueueUrl=queue_url, ReceiptHandle=handle, VisibilityTimeout=0)
    back = _poll_until(
        ctx,
        lambda: sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=2).get("Messages") or [],
        lambda msgs: len(msgs) == 1,
        timeout_s=60.0,
        interval_s=1.0,
        description="the same message after its visibility timeout was zeroed",
    )
    assert back[0]["MessageId"] == sent_id, (
        f"zeroing the visibility timeout returned {back[0]['MessageId']!r}, not the message that "
        f"was in flight ({sent_id!r})"
    )
    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=back[0]["ReceiptHandle"])


def _poll_until(ctx, probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _delete_stack_and_wait(cf, stack: str) -> None:
    """Delete and WAIT for DELETE_COMPLETE, raising if it fails or times out.

    delete_stack returns immediately; not waiting races a later check's create against a
    half-deleted stack.
    """
    from botocore.exceptions import ClientError

    try:
        cf.delete_stack(StackName=stack)
    except ClientError as exc:
        raise RuntimeError(
            f"delete_stack({stack}) raised {exc.response['Error'].get('Code')!r}"
        ) from exc
    deadline = time.monotonic() + 900.0
    last = None
    while time.monotonic() < deadline:
        try:
            status = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return
            raise RuntimeError(f"describe_stacks({stack}) raised: {exc}") from exc
        last = status
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise RuntimeError(f"stack {stack} is DELETE_FAILED")
        time.sleep(2)
    raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE within 900s (last={last!r})")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket, raising on failure."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        ]
        if objs:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "NoSuchBucket":
            raise RuntimeError(f"bucket {bucket} not deleted: {code!r}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
