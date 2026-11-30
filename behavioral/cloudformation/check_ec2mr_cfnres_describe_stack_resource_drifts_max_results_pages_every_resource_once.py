"""ec2mr-cfnres-describe-stack-resource-drifts-max-results-pages-every-resource-once."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-describe-stack-resource-drifts-max-results-pages-every-resource-once"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: Five drift-checkable resources read two at a time: pages of 2, 2 and 1.
_RESOURCES = 5
_PAGE = 2


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After drift detection on a five-parameter stack, DescribeStackResourceDrifts with MaxResults=2
    returns pages of 2, 2 and 1 joined by NextToken, covering every resource exactly once as IN_SYNC,
    so a drift report built by following the token is complete.
    """
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-behav-cfnres-drift-")
    logical = [f"P{i}" for i in range(_RESOURCES)]
    _create(ctx, name, _template({lid: {"Type": "AWS::SSM::Parameter",
                                        "Properties": {"Type": "String", "Value": lid}}
                                  for lid in logical}))

    detection = cfn.detect_stack_drift(StackName=name)["StackDriftDetectionId"]
    result = _poll(
        lambda: cfn.describe_stack_drift_detection_status(StackDriftDetectionId=detection),
        lambda r: r["DetectionStatus"] in ("DETECTION_COMPLETE", "DETECTION_FAILED"),
        description=f"drift detection {detection} finished")
    assert (result["DetectionStatus"], result.get("StackDriftStatus"),
            result.get("DriftedStackResourceCount")) == ("DETECTION_COMPLETE", "IN_SYNC", 0), (
        f"drift detection on an untouched stack ended {result['DetectionStatus']!r} / "
        f"{result.get('StackDriftStatus')!r} / {result.get('DriftedStackResourceCount')!r}: "
        f"{result.get('DetectionStatusReason')!r}"
    )

    sizes, rows, token = [], [], None
    while True:
        kwargs = {"StackName": name, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        page = cfn.describe_stack_resource_drifts(**kwargs)
        sizes.append(len(page["StackResourceDrifts"]))
        rows.extend(page["StackResourceDrifts"])
        token = page.get("NextToken")
        if not token or len(sizes) > _RESOURCES:
            break
    assert sizes == [2, 2, 1], (
        f"DescribeStackResourceDrifts(MaxResults={_PAGE}) returned pages of {sizes!r} for "
        f"{_RESOURCES} resources, expected [2, 2, 1] with no token after the last"
    )
    ids = sorted(r["LogicalResourceId"] for r in rows)
    assert ids == sorted(logical), (
        f"the pages covered {ids!r}; every resource must appear exactly once in {sorted(logical)!r}"
    )
    drift = sorted({r["StackResourceDriftStatus"] for r in rows})
    assert drift == ["IN_SYNC"], f"an untouched stack's resources report drift {drift!r}, not IN_SYNC"


#: Every stack poll is bounded by this many seconds; a stack of five SSM parameters and its drift
#: detection each settle well inside it.
_STACK_DEADLINE_S = 300

_CREATE_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE")


def _template(resources: dict) -> str:
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources},
                      sort_keys=True)


def _poll(probe, predicate, *, timeout_s=float(_STACK_DEADLINE_S), interval_s=3.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _stack_status(ctx, name: str) -> str:
    """The stack's status by NAME, or "GONE" once CloudFormation no longer resolves the name."""
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _await(ctx, name: str, terminal) -> str:
    return _poll(lambda: _stack_status(ctx, name), lambda s: s in terminal,
                 description=f"stack {name} reached one of {tuple(terminal)!r}")


def _delete_stack(ctx, name: str) -> None:
    """Delete by name and wait for the name to stop resolving; raises when the stack survives."""
    cfn = ctx.client("cloudformation")
    if _stack_status(ctx, name) == "GONE":
        return
    cfn.delete_stack(StackName=name)
    status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status == "DELETE_FAILED":
        stuck = [r["LogicalResourceId"] for r in _summaries(ctx, name)
                 if r["ResourceStatus"] == "DELETE_FAILED"]
        cfn.delete_stack(StackName=name, RetainResources=stuck)
        status = _await(ctx, name, ("GONE", "DELETE_FAILED"))
    if status != "GONE":
        raise AssertionError(f"stack {name} ended {status!r}, not deleted")


def _create(ctx, name: str, body: str) -> str:
    """create_stack with the delete registered FIRST; waits for CREATE_COMPLETE, returns the StackId."""
    ctx.verify_account_safety()
    ctx.on_cleanup(lambda: _delete_stack(ctx, name))  # BEFORE the create: a kill mid-create strands nothing
    stack_id = ctx.client("cloudformation").create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    status = _await(ctx, name, _CREATE_TERMINAL)
    assert status == "CREATE_COMPLETE", (
        f"stack {name} reached {status!r}, expected CREATE_COMPLETE -- read its stack events"
    )
    return stack_id


def _summaries(ctx, stack: str) -> list:
    """Every ListStackResources summary, following NextToken."""
    out: list = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
