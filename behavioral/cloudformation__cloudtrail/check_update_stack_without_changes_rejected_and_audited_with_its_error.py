"""update-stack-without-changes-rejected-and-audited-with-its-error."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-without-changes-rejected-and-audited-with-its-error"
GROUP = "audit"
SERVICES = ["cloudformation", "cloudtrail"]

_TAG = {"Key": "sim2real", "Value": "cfn-noop-update-audit"}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _records_by_request(ct, request_ids, since):
    """The UpdateStack management records since ``since`` whose requestID is one of ``request_ids``."""
    found = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdateStack"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in request_ids:
                found[record["requestID"]] = record
    return found


def _audited(ctx, ct, request_ids, since, cap_s=900):
    """Poll LookupEvents, backing off from 2 s, until every request is audited; CloudTrail delivers late."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    pause = 2.0
    while True:
        found = _records_by_request(ct, request_ids, since)
        if len(found) == len(request_ids):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(found)} of {len(request_ids)} UpdateStack requests reached CloudTrail in {cap_s}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(fn):
    """(code, message, request id) of the refusal fn() must raise; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected UpdateStack to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStack with the stack's own template is refused and leaves the stack un-updated; CloudTrail
    audits that request with its error and no stackId, and the changed update that follows with its stackId.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStack.html
    """
    cfn = ctx.client("cloudformation")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-cfnnoop-")

    stack_id = cfn.create_stack(StackName=name, TemplateBody=_template("Only"), Tags=[_TAG])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    stack_arn = rf"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{{12}}:stack/{re.escape(name)}/{_UUID}"
    assert re.fullmatch(stack_arn, stack_id), f"CreateStack answered StackId {stack_id!r}, not a stack ARN"
    assert _settled(ctx, cfn, stack_id) == "CREATE_COMPLETE", "the stack did not reach CREATE_COMPLETE"

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    code, message, refused_request = _refusal(
        lambda: cfn.update_stack(StackName=name, TemplateBody=_template("Only"))
    )
    assert (code, message) == ("ValidationError", "No updates are to be performed."), (
        f"a no-op update answered {(code, message)!r}"
    )
    assert re.fullmatch(_UUID, refused_request), f"the refusal's request id {refused_request!r} is not a UUID"
    after = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert after["StackStatus"] == "CREATE_COMPLETE", f"the refused update moved the stack to {after['StackStatus']!r}"
    assert "LastUpdatedTime" not in after, "the refused update stamped a LastUpdatedTime on the stack"

    accepted = cfn.update_stack(StackName=name, TemplateBody=_template("Only", "Added"))
    assert accepted["StackId"] == stack_id, "the changed update answered a StackId other than the stack's"
    accepted_request = accepted["ResponseMetadata"]["RequestId"]
    assert re.fullmatch(_UUID, accepted_request), f"the update's request id {accepted_request!r} is not a UUID"
    assert accepted_request != refused_request, "the refused and accepted updates share a request id"
    assert _settled(ctx, cfn, stack_id) == "UPDATE_COMPLETE", "the changed update did not reach UPDATE_COMPLETE"

    records = _audited(ctx, ct, {refused_request, accepted_request}, since)
    failed, passed = records[refused_request], records[accepted_request]
    got = (failed.get("errorCode"), failed.get("errorMessage"))
    assert got == ("ValidationException", "No updates are to be performed."), f"the refused update audits {got!r}"
    assert failed.get("responseElements") is None, "the refused update audits responseElements"
    assert passed.get("errorCode") is None, f"the accepted update audits errorCode {passed.get('errorCode')!r}"
    assert passed["requestParameters"] == {"stackName": name}, "the accepted update does not audit the stack name"
    assert passed["responseElements"] == {"stackId": stack_id}, "the accepted update does not audit its stackId"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
