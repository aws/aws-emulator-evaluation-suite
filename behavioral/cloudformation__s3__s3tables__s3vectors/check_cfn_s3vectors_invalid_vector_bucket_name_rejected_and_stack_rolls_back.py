"""cfn-s3vectors-invalid-vector-bucket-name-rejected-and-stack-rolls-back."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "cfn-s3vectors-invalid-vector-bucket-name-rejected-and-stack-rolls-back"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "s3", "s3tables", "s3vectors"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """S3 Vectors refuses an upper-case vector bucket name, the stack rolls back, no such vector
    bucket exists, and the stack drops out of the vector-variant count; a valid sibling counts.
    """
    cfn = ctx.client("cloudformation")
    vectors = ctx.client("s3vectors")
    tok = ctx.unique_name("sim2real-cfns3-badvec-")
    good, bad = f"{tok}-good", f"{tok}-bad"
    _launch(ctx, good, _template({"Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                                              "Properties": {"VectorBucketName": f"{tok}-v"}}}))
    # Break exactly one thing: the vector bucket name breaks S3 Vectors' lower-case rule.
    _launch(ctx, bad, _template({"Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                                             "Properties": {"VectorBucketName": "Upper_Case_Vec"}}}))
    assert _settle(cfn, good) == "CREATE_COMPLETE", "the valid vector stack did not create"
    status = _settle(cfn, bad)
    assert status == "ROLLBACK_COMPLETE", f"the invalid vector stack reached {status!r}"

    events = [e["ResourceStatus"] for e in cfn.describe_stack_events(StackName=bad)["StackEvents"]
              if e["LogicalResourceId"] == "Vectors"]
    assert "CREATE_FAILED" in events, f"the vector bucket's events are {events!r}"
    rows = [(r["ResourceType"], r["ResourceStatus"]) for r in _resources(cfn, bad)]
    assert rows == [("AWS::S3Vectors::VectorBucket", "DELETE_COMPLETE")], f"rows are {rows!r}"

    names = [b["vectorBucketName"] for p in vectors.get_paginator("list_vector_buckets").paginate()
             for b in p["vectorBuckets"]]
    assert f"{tok}-v" in names, f"the valid vector bucket is not listed: {names!r}"
    assert not any(n.lower() == "upper_case_vec" for n in names), (
        f"S3 Vectors lists a bucket for the refused name: {names!r}"
    )

    got = _breakdown(cfn, tok)
    assert got["vector"] == [good] and got["total"] == [good], (
        f"only {good!r} holds a vector bucket in an active stack; got {got!r}"
    )


#: The stack statuses the task counts as ACTIVE — exactly the two the scenario's derivation filters on.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The S3 bucket variants the task breaks the answer down by, keyed on CloudFormation resource type.
_VARIANTS = {
    "AWS::S3::Bucket": "regular",
    "AWS::S3Vectors::VectorBucket": "vector",
    "AWS::S3Tables::TableBucket": "table",
}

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

def _resources(cfn, stack: str) -> list[dict]:
    """Every StackResourceSummary, PAGINATED (a page holds at most 100)."""
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return rows

def _active_stacks(cfn, prefix: str) -> list[str]:
    """The task's first step, scoped to this check's own stacks: the account is shared, so every
    other stack in it is someone else's estate and not part of the answer."""
    names: list[str] = []
    for page in cfn.get_paginator("list_stacks").paginate(StackStatusFilter=list(_ACTIVE)):
        names.extend(s["StackName"] for s in page["StackSummaries"]
                     if s["StackName"].startswith(prefix))
    return sorted(names)

def _breakdown(cfn, prefix: str) -> dict:
    """The task's derivation: active stacks -> their resource types -> which bucket variants each
    declares. A stack counts ONCE in `total` however many buckets it declares."""
    out: dict = {"total": [], "regular": [], "vector": [], "table": []}
    for name in _active_stacks(cfn, prefix):
        kinds = {_VARIANTS[r["ResourceType"]] for r in _resources(cfn, name)
                 if r["ResourceType"] in _VARIANTS}
        if kinds:
            out["total"].append(name)
            for kind in sorted(kinds):
                out[kind].append(name)
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
