"""deploy-s3-access-point-out-of-enum-network-origin-clears-validation-and-reads-internet."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-access-point-out-of-enum-network-origin-clears-validation-and-reads-internet"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_KEY = "inbox/ledger.csv"


def _purge(s3, bucket: str) -> None:
    """Delete all versions and delete markers, then the bucket; NoSuchBucket means already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": item["Key"], "VersionId": item["VersionId"]}
                     for item in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_stack(cf, stack_id: str) -> None:
    """DeleteStack, then wait for DELETE_COMPLETE; anything else raises."""
    cf.delete_stack(StackName=stack_id)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _change_set_outcome(cf, change_set_id: str, budget_s: float = 240.0) -> dict:
    """The change set once it leaves its pending states."""
    limit = time.monotonic() + budget_s
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > limit:
            raise AssertionError(f"change set stuck in {described['Status']!r} for {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:data")
def run(ctx) -> None:
    """A change set giving AWS::S3::AccessPoint a NetworkOrigin outside Internet and VPC raises no
    validation event, because the property is read-only; executed, it yields an Internet access
    point whose GetAtt alias works as a bucket name for the bucket's objects.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-apenum-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    payload = f"id,amount\n{ctx.unique_name('row-')},42\n".encode()
    s3.put_object(Bucket=bucket, Key=_KEY, Body=payload, ContentType="text/csv")

    template = {
        "Resources": {"Gate": {"Type": "AWS::S3::AccessPoint", "Properties": {
            "Bucket": bucket, "Name": ctx.unique_name("sim2real-apenum-"),
            "NetworkOrigin": "Public"}}},
        "Outputs": {
            "Origin": {"Value": {"Fn::GetAtt": ["Gate", "NetworkOrigin"]}},
            "Alias": {"Value": {"Fn::GetAtt": ["Gate", "Alias"]}},
        },
    }
    made = cf.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-apenum-"), ChangeSetType="CREATE",
        ChangeSetName=ctx.unique_name("sim2real-apenum-cs-"), Tags=_LABEL,
        TemplateBody=json.dumps(template))
    stack_id = made["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cf, stack_id))
    outcome = _change_set_outcome(cf, made["Id"])
    assert (outcome["Status"], outcome["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"a read-only NetworkOrigin must not fail the change set: "
        f"{(outcome['Status'], outcome['ExecutionStatus'])!r}")
    events = cf.describe_events(ChangeSetName=made["Id"])["OperationEvents"]
    flagged = [e for e in events if e.get("EventType") == "VALIDATION_ERROR"]
    assert flagged == [], f"validation events for the read-only NetworkOrigin: {flagged!r}"
    actions = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
               for c in outcome["Changes"]]
    assert actions == [("Gate", "Add")], f"change set actions: {actions!r}"

    cf.execute_change_set(ChangeSetName=made["Id"])
    cf.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    assert outputs["Origin"] == "Internet", (
        f"GetAtt NetworkOrigin after declaring 'Public': expected 'Internet', got {outputs['Origin']!r}")

    alias = outputs["Alias"]
    head = s3.head_object(Bucket=alias, Key=_KEY)
    assert (head["ContentLength"], head["ContentType"]) == (len(payload), "text/csv"), (
        f"HeadObject through the alias: {(head['ContentLength'], head['ContentType'])!r}")
    read = s3.get_object(Bucket=alias, Key=_KEY)["Body"].read()
    assert read == payload, f"the alias served {read!r}, the bucket holds {payload!r}"

    _delete_stack(cf, stack_id)
    final = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"the access point stack ended {final!r}"
    kept = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert kept == payload, "the bucket's object must survive the access point's delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
