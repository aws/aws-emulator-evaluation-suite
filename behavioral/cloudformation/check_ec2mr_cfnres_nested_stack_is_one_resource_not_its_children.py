"""ec2mr-cfnres-nested-stack-is-one-resource-not-its-children."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-nested-stack-is-one-resource-not-its-children"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A nested stack is one AWS::CloudFormation::Stack resource whose PhysicalResourceId is the
    child ARN; child resources appear only when that ARN is queried, and only the child has
    ParentId/RootId."""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-cfnres-nest-")
    # Region literal: CreateBucket rejects a us-east-1 LocationConstraint, so that region forks.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    child_template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ChildParam": {"Type": "AWS::SSM::Parameter",
                           "Properties": {"Type": "String", "Value": "child"}},
            "ChildQueue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    s3.put_object(Bucket=bucket, Key="child.json", Body=json.dumps(child_template).encode())
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key="child.json"))
    # The TemplateURL is the object's path-style S3 URL.
    url = ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{bucket}/child.json", bucket, "child.json")

    stack = ctx.unique_name("sim2real-behav-cfnres-parent-")
    parent_template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ParentParam": {"Type": "AWS::SSM::Parameter",
                            "Properties": {"Type": "String", "Value": "parent"}},
            "Child": {"Type": "AWS::CloudFormation::Stack",
                      "Properties": {"TemplateURL": url}},
        },
    }
    created = cfn.create_stack(StackName=stack, TemplateBody=json.dumps(parent_template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    parent_rows = _summaries(cfn, stack)
    parent_logical = sorted(r["LogicalResourceId"] for r in parent_rows)
    assert parent_logical == ["Child", "ParentParam"], (
        f"the parent lists {parent_logical!r}; one level deep it holds exactly its own two "
        f"resources, and the child's are NOT among them"
    )
    for child_only in ("ChildParam", "ChildQueue"):
        assert child_only not in parent_logical, (
            f"the parent's resource list contains {child_only!r}, which belongs to the nested "
            f"stack — an emulator that flattens the tree has changed what the count means"
        )

    child_row = next(r for r in parent_rows if r["LogicalResourceId"] == "Child")
    assert child_row["ResourceType"] == "AWS::CloudFormation::Stack", (
        f"the nested stack's ResourceType is {child_row['ResourceType']!r}"
    )
    child_arn = child_row["PhysicalResourceId"]
    assert child_arn.startswith(f"arn:aws:cloudformation:{ctx.region}:"), (
        f"the nested stack's PhysicalResourceId is {child_arn!r}; real AWS reports the child's "
        f"stack ARN, which is what makes the second hop possible"
    )
    assert child_arn != created["StackId"], (
        f"the child's ARN equals the parent's StackId ({child_arn!r}) — they are different stacks"
    )

    # Hop two: the physical id IS the handle, and the closure is the union of the two levels.
    child_logical = sorted(r["LogicalResourceId"] for r in _summaries(cfn, child_arn))
    assert child_logical == ["ChildParam", "ChildQueue"], (
        f"addressing the child by the ARN the parent reported listed {child_logical!r}"
    )

    child_stack = cfn.describe_stacks(StackName=child_arn)["Stacks"][0]
    parent_stack = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    assert child_stack["ParentId"] == created["StackId"], (
        f"the child reports ParentId {child_stack.get('ParentId')!r}, not the parent's StackId "
        f"{created['StackId']!r}"
    )
    assert child_stack["RootId"] == created["StackId"], (
        f"the child reports RootId {child_stack.get('RootId')!r}, not {created['StackId']!r}"
    )
    for key in ("ParentId", "RootId"):
        assert key not in parent_stack, (
            f"the ROOT stack carries {key}={parent_stack.get(key)!r} — real AWS omits both keys on a "
            f"stack with no parent, and an emulator answering None or the stack's own id there gives "
            f"a caller walking the tree a cycle"
        )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _drop_bucket(s3, bucket: str) -> None:
    """Empty then delete. NoSuchBucket is not a failure — an earlier cleanup may have run first."""
    import sys

    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
