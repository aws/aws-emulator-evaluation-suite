"""cfn-s3vectors-index-naming-its-bucket-by-ref-arn-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3vectors-index-naming-its-bucket-by-ref-arn-rejected"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "s3", "s3tables", "s3vectors"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Ref of an AWS::S3Vectors::VectorBucket is its ARN: feeding that Ref into VectorBucketName
    (instead of VectorBucketArn) fails CloudFormation's property validation and the stack rolls
    back, while the same Ref used as VectorBucketArn creates.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-ref-")
    good, bad = f"{tok}-good", f"{tok}-bad"

    def body(vname: str, prop: str) -> str:
        return _template({
            "Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                        "Properties": {"VectorBucketName": vname}},
            "Index": {"Type": "AWS::S3Vectors::Index", "Properties": {
                prop: {"Ref": "Vectors"}, "IndexName": "byref", "DataType": "float32",
                "Dimension": 4, "DistanceMetric": "cosine"}},
        }, {"Ref": {"Value": {"Ref": "Vectors"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Vectors", "VectorBucketArn"]}}})

    _launch(ctx, good, body(f"{tok}-g", "VectorBucketArn"))
    # Break exactly one thing: the ARN-valued Ref feeds the NAME property.
    _launch(ctx, bad, body(f"{tok}-b", "VectorBucketName"))
    assert _settle(cfn, good) == "CREATE_COMPLETE", "the VectorBucketArn stack did not create"
    status = _settle(cfn, bad)
    assert status == "ROLLBACK_COMPLETE", (
        f"an Index given an ARN as VectorBucketName reached {status!r}, expected ROLLBACK_COMPLETE"
    )
    events = [e["ResourceStatus"] for e in cfn.describe_stack_events(StackName=bad)["StackEvents"]
              if e["LogicalResourceId"] == "Index"]
    assert "CREATE_FAILED" in events, f"the index's events are {events!r}"

    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=good)["Stacks"][0].get("Outputs", [])}
    assert outs.get("Ref") == outs.get("Arn") and outs.get("Ref", "").startswith("arn:"), (
        f"Ref of the vector bucket is {outs.get('Ref')!r} and its VectorBucketArn is "
        f"{outs.get('Arn')!r}; Ref must be the ARN"
    )
    idx = ctx.client("s3vectors").get_index(vectorBucketName=f"{tok}-g", indexName="byref")["index"]
    assert idx["indexName"] == "byref", f"the control index resolves as {idx!r}"


#: The stack create/delete poll. Over 300, so the suite's re-validation ceiling is lifted to fit a
#: stack round trip that rolls back or tears down a bucket.
_STACK_DEADLINE_S = 600

def _template(resources: dict, outputs: dict | None = None) -> str:
    body: dict = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if outputs:
        body["Outputs"] = outputs
    return json.dumps(body)

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]

def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state and return where it landed."""
    return _poll(lambda: _stack_status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settled")

def _launch(ctx, stack: str, body: str, *, cfn=None, params: dict | None = None) -> str:
    """create_stack asynchronously with its delete registered on the very next statement; returns
    the StackId. A delete that fails to land the stack on GONE raises."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(cfn, stack),
                        lambda s: s in ("GONE", "DELETE_FAILED"),
                        timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                        description=f"stack {stack} deleted")
        assert status == "GONE", f"stack {stack} reached {status}, expected GONE"

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_delete_net)
    return stack_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
