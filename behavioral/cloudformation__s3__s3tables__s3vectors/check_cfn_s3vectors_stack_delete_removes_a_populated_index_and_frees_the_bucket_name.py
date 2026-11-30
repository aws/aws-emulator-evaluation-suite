"""cfn-s3vectors-stack-delete-removes-a-populated-index-and-frees-the-bucket-name."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3vectors-stack-delete-removes-a-populated-index-and-frees-the-bucket-name"
GROUP = "stack-functional"
SERVICES = ["cloudformation", "s3vectors"]

_STACK_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:deploy", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting a stack whose index still holds vectors completes: the vector bucket is then refused
    NotFoundException, and its name can be created again holding no index, so a torn-down vector
    stack leaves nothing that still counts or blocks a redeploy."""
    cfn = ctx.client("cloudformation")
    vectors = ctx.client("s3vectors")
    tok = ctx.unique_name("sim2real-cfns3-vdel-")
    stack, vname = f"{tok}-s", f"{tok}-v"
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                        "Properties": {"VectorBucketName": vname}},
            "Index": {"Type": "AWS::S3Vectors::Index", "Properties": {
                "VectorBucketArn": {"Ref": "Vectors"},
                "IndexName": "points", "DataType": "float32", "Dimension": 3,
                "DistanceMetric": "euclidean"}},
        },
    })
    cfn.create_stack(StackName=stack, TemplateBody=body,
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", f"stack {stack} did not create"

    vectors.put_vectors(vectorBucketName=vname, indexName="points", vectors=[
        {"key": "east", "data": {"float32": [1.0, 0.0, 0.0]}},
        {"key": "north", "data": {"float32": [0.0, 1.0, 0.0]}},
    ])
    held = sorted(v["key"] for v in vectors.list_vectors(vectorBucketName=vname,
                                                          indexName="points")["vectors"])
    assert held == ["east", "north"], f"the stack's index holds {held!r} before the delete"

    assert _delete_stack(cfn, stack) == "GONE", f"stack {stack} did not delete"
    got = _error(lambda: vectors.get_vector_bucket(vectorBucketName=vname))
    expected = ("NotFoundException", "The specified vector bucket could not be found")
    assert got == expected, f"GetVectorBucket after the stack delete: expected {expected!r}, got {got!r}"

    second_delete = _error(lambda: vectors.delete_vector_bucket(vectorBucketName=vname))
    assert second_delete == expected, (
        f"a mutation (DeleteVectorBucket) on the torn-down name: expected {expected!r}, got {second_delete!r}"
    )

    _recreate(ctx, vectors, vname)
    indexes = vectors.list_indexes(vectorBucketName=vname)["indexes"]
    assert indexes == [], (
        f"the recreated bucket {vname!r} holds indexes {[i['indexName'] for i in indexes]!r}; "
        f"the stack's populated index must be gone with it"
    )


def _recreate(ctx, vectors, name: str) -> None:
    """CreateVectorBucket under the freed name, with its delete registered at once."""
    vectors.create_vector_bucket(vectorBucketName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=name),
                             "NotFoundException"))


def _error(fn):
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; the deleted vector bucket must be refused")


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


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _status(cfn, stack: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return "GONE"
        raise


def _settle(cfn, stack: str) -> str:
    return _poll(lambda: _status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settles")


def _delete_stack(cfn, stack: str) -> str:
    """Delete the stack and wait; raises unless it is gone."""
    if _status(cfn, stack) == "GONE":
        return "GONE"
    cfn.delete_stack(StackName=stack)
    status = _poll(lambda: _status(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                   timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                   description=f"stack {stack} deleted")
    if status != "GONE":
        raise RuntimeError(f"stack {stack} reached {status}")
    return status


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
