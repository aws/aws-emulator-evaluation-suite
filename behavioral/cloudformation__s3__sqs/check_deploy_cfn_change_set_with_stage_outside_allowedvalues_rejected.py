"""deploy-cfn-change-set-with-stage-outside-allowedvalues-rejected."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-change-set-with-stage-outside-allowedvalues-rejected"
GROUP = "deploy-cfn-from-s3"
SERVICES = ["cloudformation", "s3", "sqs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"
TEMPLATE = "cfn-stage-region-mapped-queue.yaml"


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChangeSet on a live stack with a Stage outside AllowedValues is refused ValidationError
    and leaves no change set, while an allowed Stage yields a reviewable change set that replaces
    the queue and changes nothing until executed."""
    s3 = ctx.client("s3")
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    bucket = ctx.unique_name("sim2real-scn-cfncs-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region whose CreateBucket must omit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = f"cfn-templates/{TEMPLATE}"
    s3.put_object(Bucket=bucket, Key=key, Body=(DEPLOYMENTS / TEMPLATE).read_bytes(),
                  ContentType="text/yaml")
    url = _object_url(ctx, bucket, key)

    stack = ctx.unique_name("sim2real-scn-csstk-")
    prefix = ctx.unique_name("sim2real-scn-csq-")
    ctx.on_cleanup(lambda: _delete_stack(cf, stack))
    cf.create_stack(StackName=stack, TemplateURL=url, Tags=[{"Key": "sim2real", "Value": CHECK}],
                    Parameters=_params("gamma", prefix))
    created = _settle(cf, stack)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the gamma stack ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    queue_url = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}["QueueUrl"]
    assert _retention(sqs, queue_url) == "14400", "the gamma queue must keep StageConfig gamma retention"

    got = _error(lambda: cf.create_change_set(
        StackName=stack, ChangeSetName="to-delta", ChangeSetType="UPDATE", TemplateURL=url,
        Parameters=_params("delta", prefix)))
    expected = ("ValidationError", "Parameter 'Stage' must be one of AllowedValues")
    assert got == expected, f"CreateChangeSet with Stage=delta: expected {expected!r}, got {got!r}"
    left = [c["ChangeSetName"] for c in cf.list_change_sets(StackName=stack)["Summaries"]]
    assert left == [], f"the refused CreateChangeSet left change sets {left!r}"
    status = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the refused change set moved the stack to {status!r}"

    cf.create_change_set(StackName=stack, ChangeSetName="to-beta", ChangeSetType="UPDATE",
                         TemplateURL=url, Parameters=_params("beta", prefix))
    ctx.on_cleanup(_teardown(lambda: cf.delete_change_set(StackName=stack, ChangeSetName="to-beta"),
                             "ChangeSetNotFound"))
    change_set = _poll(lambda: cf.describe_change_set(StackName=stack, ChangeSetName="to-beta"),
                       lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=300.0,
                       description="the beta change set settles")
    assert change_set["Status"] == "CREATE_COMPLETE", (
        f"the beta change set ended {change_set['Status']!r}: {change_set.get('StatusReason')!r}"
    )
    changes = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement")) for c in change_set["Changes"]]
    assert changes == [("MappedQueue", "Modify", "True")], (
        f"the beta change set lists {changes!r}; the Tier in QueueName forces a replacement"
    )
    assert _retention(sqs, queue_url) == "14400", "an unexecuted change set changed the live queue"
    status = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"an unexecuted change set moved the stack to {status!r}"


def _params(stage: str, prefix: str) -> list[dict]:
    return [{"ParameterKey": "Stage", "ParameterValue": stage},
            {"ParameterKey": "NamePrefix", "ParameterValue": prefix}]


def _retention(sqs, url: str) -> str:
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["MessageRetentionPeriod"])[
        "Attributes"]["MessageRetentionPeriod"]


def _error(fn):
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; a Stage outside AllowedValues must be refused")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s")
        time.sleep(interval_s)


def _describe(cf, stack: str):
    try:
        return cf.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return None
        raise


def _settle(cf, stack: str) -> dict:
    return _poll(lambda: _describe(cf, stack),
                 lambda s: s is not None and not s["StackStatus"].endswith("_IN_PROGRESS"),
                 timeout_s=900.0, description=f"stack {stack} settles")


def _delete_stack(cf, stack: str) -> None:
    """Delete the stack and wait; raises unless it is gone."""
    if _describe(cf, stack) is None:
        return
    cf.delete_stack(StackName=stack)
    last = _poll(lambda: _describe(cf, stack),
                 lambda s: s is None or s["StackStatus"] in ("DELETE_COMPLETE", "DELETE_FAILED"),
                 timeout_s=900.0, description=f"stack {stack} deleted")
    if last is not None and last["StackStatus"] == "DELETE_FAILED":
        raise RuntimeError(f"stack {stack} reached DELETE_FAILED: {last.get('StackStatusReason')!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; failures raise."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _object_url(ctx, bucket: str, key: str) -> str:
    """The object's path-style S3 URL CloudFormation reads the template from."""
    return ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{key}", bucket, key)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
