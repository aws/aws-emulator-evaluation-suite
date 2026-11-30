"""cfn-s3-active-bucket-stack-count-is-region-scoped."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-active-bucket-stack-count-is-region-scoped"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The count of bucket-declaring stacks is scoped to one region: a stack in another region is
    absent from this region's derivation and unresolvable by name through this region's endpoint,
    and the bucket it declares is physically provisioned in that other region, not in ctx.region.
    """
    # Region literals, deliberately: the claim IS cross-region, so a second region must be named,
    # and either fixed literal differs from the account's region.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    here_cfn = ctx.client("cloudformation")
    far_cfn = ctx.client("cloudformation", region=other)
    tok = ctx.unique_name("sim2real-cfns3-reg-")
    here, far = f"{tok}-here", f"{tok}-far"
    body = _template({"Data": {"Type": "AWS::S3::Bucket"}})
    ctx.on_cleanup(_teardown_both(here_cfn, here, far_cfn, far))
    _create_stack(here_cfn, here, body)
    _create_stack(far_cfn, far, body)
    assert _settle(here_cfn, here) == "CREATE_COMPLETE", "the local stack did not create"
    assert _settle(far_cfn, far) == "CREATE_COMPLETE", f"the {other} stack did not create"

    assert _breakdown(here_cfn, tok)["total"] == [here], (
        f"{ctx.region} counted {_breakdown(here_cfn, tok)['total']!r}, expected only {here!r}"
    )
    assert _breakdown(far_cfn, tok)["total"] == [far], (
        f"{other} counted {_breakdown(far_cfn, tok)['total']!r}, expected only {far!r}"
    )
    code, message = _error_code_and_message(lambda: here_cfn.list_stack_resources(StackName=far))
    assert code == "ValidationError", (
        f"{ctx.region} resolved the {other} stack {far!r} by name (got {code!r})"
    )
    assert message == f"Stack with id {far} does not exist", (
        f"{ctx.region} refused unknown stack {far!r} with message {message!r}"
    )

    far_bucket = next(r["PhysicalResourceId"] for r in _resources(far_cfn, far))
    loc = ctx.client("s3", region=other).get_bucket_location(Bucket=far_bucket)
    # us-east-1 is S3's documented null LocationConstraint, not a pinned region.
    region = loc.get("LocationConstraint") or "us-east-1"
    assert region == other, f"the far stack's bucket is in {region!r}, expected {other!r}"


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

def _error_code_and_message(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS, because real AWS
    rejects it and an emulator accepting it is the finding."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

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

def _create_stack(cfn, stack: str, body: str) -> str:
    """create_stack, tagged so a tag search finds it; returns the StackId."""
    return cfn.create_stack(
        StackName=stack, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]


def _teardown_both(here_cfn, here: str, far_cfn, far: str):
    """One cleanup net for both regions: issues both deletes first, then waits on both, so the
    cost is the slower region's wait rather than their sum. A failed delete raises."""

    def run_cleanup() -> None:
        here_cfn.delete_stack(StackName=here)
        far_cfn.delete_stack(StackName=far)
        here_status = _poll(lambda: _stack_status(here_cfn, here),
                            lambda s: s in ("GONE", "DELETE_FAILED"),
                            timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                            description=f"stack {here} deleted")
        far_status = _poll(lambda: _stack_status(far_cfn, far),
                           lambda s: s in ("GONE", "DELETE_FAILED"),
                           timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                           description=f"stack {far} deleted")
        assert here_status == "GONE", f"stack {here} reached {here_status}, not GONE"
        assert far_status == "GONE", f"stack {far} reached {far_status}, not GONE"

    return run_cleanup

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
