"""update-stack-returned-stack-id-matches-the-audited-update-event."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-returned-stack-id-matches-the-audited-update-event"
GROUP = "audit"
SERVICES = ["cloudformation", "cloudtrail"]

_TAG = {"Key": "sim2real", "Value": "cfn-update-stack-id-audit"}


def _template(*handles: str) -> str:
    return json.dumps({"Resources": {h: {"Type": "AWS::CloudFormation::WaitConditionHandle"} for h in handles}})


def _wait_s(ctx, cap_s):
    """A poll deadline: cap_s, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _settled(ctx, cfn, stack_id, cap_s=300):
    """Poll DescribeStacks until the stack leaves every *_IN_PROGRESS status; return that status."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {cap_s}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id):
    """Delete the stack and wait for DELETE_COMPLETE; raise on any other end."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 180
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _update_events(ct, stack_name, since):
    """Every UpdateStack management event since ``since`` whose request named ``stack_name``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdateStack"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("stackName") == stack_name:
                found.append(record)
    return found


def _audited(ctx, ct, stack_name, since, cap_s=900):
    """Poll LookupEvents, backing off from 2 s, until the update is audited; CloudTrail delivers late."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    pause = 2.0
    while True:
        events = _update_events(ct, stack_name, since)
        if events:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(f"no UpdateStack event naming the stack reached CloudTrail in {cap_s}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateStack answers with the StackId of the stack it updated, and CloudTrail's UpdateStack record
    carries that same stackId in its responseElements for the request naming the stack.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStack.html
    """
    cfn = ctx.client("cloudformation")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-cfnupd-")

    stack_id = cfn.create_stack(StackName=name, TemplateBody=_template("First"), Tags=[_TAG])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    assert _settled(ctx, cfn, stack_id) == "CREATE_COMPLETE", "the stack did not reach CREATE_COMPLETE"

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    answer = cfn.update_stack(StackName=name, TemplateBody=_template("First", "Second"))
    returned = answer["StackId"]
    assert returned == stack_id, "UpdateStack answered a StackId other than the one CreateStack returned"
    shape = rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{name}/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, returned), "UpdateStack's StackId is not this stack's ARN in this account and Region"

    assert _settled(ctx, cfn, stack_id) == "UPDATE_COMPLETE", "the update did not reach UPDATE_COMPLETE"
    resources = sorted(r["LogicalResourceId"] for r in cfn.describe_stack_resources(StackName=returned)["StackResources"])
    assert resources == ["First", "Second"], f"the stack holds {resources!r} after the update"

    events = _audited(ctx, ct, name, since)
    assert len(events) == 1, f"{len(events)} UpdateStack events named the stack, expected 1"
    record = events[0]
    assert record["eventSource"] == "cloudformation.amazonaws.com", f"event source {record['eventSource']!r}"
    assert record.get("errorCode") is None, f"the audited update carries errorCode {record.get('errorCode')!r}"
    assert record["responseElements"] == {"stackId": returned}, (
        f"responseElements keys {sorted(record['responseElements'] or {})!r} do not hold exactly the returned stackId"
    )
    assert record["recipientAccountId"] == ctx.account, "the event was recorded for another account"

    _remove_stack(cfn, stack_id)
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        raise AssertionError(f"reading the deleted stack by StackId failed: {exc.response['Error']!r}") from exc
    assert status == "DELETE_COMPLETE", f"deleted stack reads {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
