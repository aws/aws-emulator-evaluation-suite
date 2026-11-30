"""cfn-s3-one-stack-declaring-all-three-variants-counts-once."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-one-stack-declaring-all-three-variants-counts-once"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3", "s3tables", "s3vectors"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A single stack declaring a regular, a vector and a table bucket counts once in the stack
    total yet appears under all three variant breakdowns, so the per-variant totals outnumber the
    stack count: 3 stacks hold 5 variant memberships.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-mix-")
    mixed, vec, tab = f"{tok}-mixed", f"{tok}-vec", f"{tok}-tab"
    _launch(ctx, mixed, _template({
        "Plain": {"Type": "AWS::S3::Bucket"},
        "Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                    "Properties": {"VectorBucketName": f"{tok}-mv"}},
        "Tables": {"Type": "AWS::S3Tables::TableBucket",
                   "Properties": {"TableBucketName": f"{tok}-mt"}},
    }))
    _launch(ctx, vec, _template({"Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                                             "Properties": {"VectorBucketName": f"{tok}-v"}}}))
    _launch(ctx, tab, _template({"Tables": {"Type": "AWS::S3Tables::TableBucket",
                                            "Properties": {"TableBucketName": f"{tok}-t"}}}))
    for name in (mixed, vec, tab):
        status = _settle(cfn, name)
        assert status == "CREATE_COMPLETE", f"stack {name} reached {status!r}"

    types = sorted(r["ResourceType"] for r in _resources(cfn, mixed))
    assert types == ["AWS::S3::Bucket", "AWS::S3Tables::TableBucket",
                     "AWS::S3Vectors::VectorBucket"], (
        f"the mixed stack lists resource types {types!r}"
    )

    got = _breakdown(cfn, tok)
    assert got["total"] == sorted([mixed, tab, vec]), f"total is {got['total']!r}"
    assert got["regular"] == [mixed], f"regular is {got['regular']!r}, expected [{mixed!r}]"
    assert got["vector"] == sorted([mixed, vec]), f"vector is {got['vector']!r}"
    assert got["table"] == sorted([mixed, tab]), f"table is {got['table']!r}"
    memberships = len(got["regular"]) + len(got["vector"]) + len(got["table"])
    assert (len(got["total"]), memberships) == (3, 5), (
        f"3 stacks hold 5 variant memberships; derived {len(got['total'])} and {memberships}"
    )


#: The stack statuses the task counts as ACTIVE — exactly the two its derivation filters on.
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
