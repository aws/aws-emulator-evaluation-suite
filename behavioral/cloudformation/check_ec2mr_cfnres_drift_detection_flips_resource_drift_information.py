"""ec2mr-cfnres-drift-detection-flips-resource-drift-information."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-drift-detection-flips-resource-drift-information"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: Drift detection is asynchronous and its status operation has to be polled; this bounds the wait.
_DRIFT_DEADLINE_S = 360


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each resource's DriftInformation flips NOT_CHECKED -> IN_SYNC after detection (a modeled
    LastCheckTimestamp is tolerated), while the stack's DriftInformation gains a fresh timestamp."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-drift-")
    # Both types support drift detection, so every row below must reach IN_SYNC.
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"MessageRetentionPeriod": 3600}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    before = {s["LogicalResourceId"]: s["DriftInformation"] for s in _summaries(cfn, stack)}
    assert sorted(before) == ["Queue", "Topic"], f"the stack lists {sorted(before)!r}"
    for lid, info in sorted(before.items()):
        assert info == {"StackResourceDriftStatus": "NOT_CHECKED"}, (
            f"{lid!r} reports DriftInformation {info!r} before any detection; real AWS reports "
            f"NOT_CHECKED and OMITS LastCheckTimestamp entirely"
        )
    stack_before = cfn.describe_stacks(StackName=stack)["Stacks"][0]["DriftInformation"]
    assert stack_before == {"StackDriftStatus": "NOT_CHECKED"}, (
        f"the stack reports DriftInformation {stack_before!r} before detection"
    )

    # A generous lower bound on "the detection happened now", tolerant of clock skew between this
    # host and the service, so a hardcoded or epoch timestamp still fails.
    not_before = datetime.now(timezone.utc) - timedelta(minutes=10)
    detection_id = cfn.detect_stack_drift(StackName=stack)["StackDriftDetectionId"]
    detection = _poll(
        lambda: cfn.describe_stack_drift_detection_status(StackDriftDetectionId=detection_id),
        lambda d: d["DetectionStatus"] != "DETECTION_IN_PROGRESS",
        timeout_s=float(_DRIFT_DEADLINE_S),
        description="drift detection finished",
    )
    assert detection["DetectionStatus"] == "DETECTION_COMPLETE", (
        f"detection ended {detection['DetectionStatus']!r}: "
        f"{detection.get('DetectionStatusReason')!r}"
    )
    assert detection["StackDriftStatus"] == "IN_SYNC", (
        f"an untouched stack detected as {detection['StackDriftStatus']!r}; nothing modified its "
        f"resources, so IN_SYNC is the only correct answer"
    )
    assert detection["DriftedStackResourceCount"] == 0, (
        f"detection counted {detection['DriftedStackResourceCount']} drifted resources on a stack "
        f"nobody touched"
    )

    after = {s["LogicalResourceId"]: s["DriftInformation"] for s in _summaries(cfn, stack)}
    for lid, info in sorted(after.items()):
        # Real AWS adds nothing else; the model documents an optional LastCheckTimestamp.
        assert info == {"StackResourceDriftStatus": "IN_SYNC"} or (
            set(info) == {"StackResourceDriftStatus", "LastCheckTimestamp"}
            and info["StackResourceDriftStatus"] == "IN_SYNC"
        ), (
            f"{lid!r} reports {info!r} after DETECTION_COMPLETE; expected StackResourceDriftStatus "
            f"IN_SYNC with at most the modeled LastCheckTimestamp beside it"
        )

    described = {r["LogicalResourceId"]: r["DriftInformation"]
                 for r in cfn.describe_stack_resources(StackName=stack)["StackResources"]}
    assert described == after, (
        f"DescribeStackResources reports drift {described!r} where ListStackResources reports "
        f"{after!r}"
    )
    detail = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Queue")["StackResourceDetail"]["DriftInformation"]
    assert detail == after["Queue"], (
        f"the singular call reports drift {detail!r} where the list reports {after['Queue']!r}"
    )

    # The per-resource drift records carry the actual/expected properties, which is the evidence
    # behind the summary flag.
    drifts = {d["LogicalResourceId"]: d for d in cfn.describe_stack_resource_drifts(
        StackName=stack)["StackResourceDrifts"]}
    assert sorted(drifts) == ["Queue", "Topic"], (
        f"the drift records cover {sorted(drifts)!r}, expected both resources"
    )
    for lid, d in sorted(drifts.items()):
        assert d["StackResourceDriftStatus"] == "IN_SYNC", (
            f"{lid!r}'s drift record says {d['StackResourceDriftStatus']!r}"
        )
        assert not d.get("PropertyDifferences"), (
            f"{lid!r} is IN_SYNC but lists property differences {d.get('PropertyDifferences')!r}"
        )
    stack_after = cfn.describe_stacks(StackName=stack)["Stacks"][0]["DriftInformation"]
    assert stack_after["StackDriftStatus"] == "IN_SYNC", (
        f"the stack still reports {stack_after!r} after DETECTION_COMPLETE"
    )
    # The asymmetry: the STACK's DriftInformation is the one that carries the instant.
    assert "LastCheckTimestamp" in stack_after, (
        f"the stack's DriftInformation is {stack_after!r} after detection — real AWS adds the "
        f"timestamp at the STACK level, which is the only place it appears"
    )
    assert stack_after["LastCheckTimestamp"] >= not_before, (
        f"the stack's LastCheckTimestamp is {stack_after['LastCheckTimestamp']!r}, which predates "
        f"this run ({not_before!r}) — it must be the detection that just happened"
    )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _poll(probe, predicate, *, timeout_s=240.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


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
