"""cfn-s3-omitted-encryption-defaults-on-vector-and-table-buckets."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-omitted-encryption-defaults-on-vector-and-table-buckets"
GROUP = "representation"
SERVICES = ["cloudformation", "s3", "s3tables", "s3vectors"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A vector bucket and a table bucket declared with NO encryption configuration come back with
    the documented default, SSE-S3 (AES256) — on the vector bucket, on an index inside it, and on
    the table bucket.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-enc-")
    stack, vname, tname = f"{tok}-s", f"{tok}-v", f"{tok}-t"
    _launch(ctx, stack, _template({
        "Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                    "Properties": {"VectorBucketName": vname}},
        "Index": {"Type": "AWS::S3Vectors::Index", "Properties": {
            "VectorBucketArn": {"Ref": "Vectors"}, "IndexName": "plain", "DataType": "float32",
            "Dimension": 2, "DistanceMetric": "cosine"}},
        "Tables": {"Type": "AWS::S3Tables::TableBucket",
                   "Properties": {"TableBucketName": tname}},
    }, {"Tables": {"Value": {"Ref": "Tables"}}}))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"

    vectors = ctx.client("s3vectors")
    vb = vectors.get_vector_bucket(vectorBucketName=vname)["vectorBucket"]
    assert vb.get("encryptionConfiguration") == {"sseType": "AES256"}, (
        f"the vector bucket reports encryption {vb.get('encryptionConfiguration')!r}"
    )
    idx = vectors.get_index(vectorBucketName=vname, indexName="plain")["index"]
    assert idx.get("encryptionConfiguration") == {"sseType": "AES256"}, (
        f"the index reports encryption {idx.get('encryptionConfiguration')!r}"
    )
    arn = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}["Tables"]
    enc = ctx.client("s3tables").get_table_bucket_encryption(tableBucketARN=arn)
    assert enc.get("encryptionConfiguration") == {"sseAlgorithm": "AES256"}, (
        f"the table bucket reports encryption {enc.get('encryptionConfiguration')!r}"
    )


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
    the StackId. The net raises when the delete does not complete."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        try:
            cfn.delete_stack(StackName=stack)
            status = _poll(lambda: _stack_status(cfn, stack),
                           lambda s: s in ("GONE", "DELETE_FAILED"),
                           timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                           description=f"stack {stack} deleted")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if status != "GONE":
            raise RuntimeError(f"stack {stack} reached {status}")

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
