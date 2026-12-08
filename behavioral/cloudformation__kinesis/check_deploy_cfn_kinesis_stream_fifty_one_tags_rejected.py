"""deploy-cfn-kinesis-stream-fifty-one-tags-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-stream-fifty-one-tags-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_LIMIT = 50


def _labels(count: int) -> dict:
    """``count`` distinct tags, one of them the cleanup tag."""
    out = {"sim2real": CHECK}
    out.update({f"label-{i:02d}": f"value-{i:02d}" for i in range(1, count)})
    return out


def _body(stream: str, labels: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Feed": {
                "Type": "AWS::Kinesis::Stream",
                "Properties": {
                    "Name": stream,
                    "ShardCount": 1,
                    "Tags": [{"Key": k, "Value": v} for k, v in labels.items()],
                },
            },
        },
    })


def _wait_stack(cfn, stack_id: str, budget_s: float = 600.0) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS status; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _wait_stack(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished {final!r}")


def _launch(ctx, cfn, stream: str, labels: dict) -> str:
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-tagcap-stack-"),
                                TemplateBody=_body(stream, labels),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    return stack_id


def _feed_statuses(cfn, stack_id: str) -> list:
    """Every status the stream resource reached, oldest first."""
    events, kw = [], {"StackName": stack_id}
    while True:
        page = cfn.describe_stack_events(**kw)
        events += [e["ResourceStatus"] for e in page["StackEvents"]
                   if e["LogicalResourceId"] == "Feed"]
        if not page.get("NextToken"):
            return events[::-1]
        kw["NextToken"] = page["NextToken"]


def _refused(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; returning normally fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Kinesis::Stream takes at most 50 tags: with 51 the resource fails to create and the
    stack rolls back with no stream made, while 50 create an active stream that lists exactly 50
    tags: the three aws:cloudformation tags and 47 template tags, each with its template value.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kinesis-stream.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/tagging.html
    """
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")

    # Legal neighbour first: exactly the limit.
    kept = ctx.unique_name("sim2real-tagcap-ok-")
    at_limit = _labels(_LIMIT)
    ok_stack = _launch(ctx, cfn, kept, at_limit)
    status = _wait_stack(cfn, ok_stack)
    assert status == "CREATE_COMPLETE", f"the {_LIMIT}-tag stream stack finished {status!r}"
    summary = kin.describe_stream_summary(StreamName=kept)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", f"the accepted stream is {summary['StreamStatus']!r}"
    # The stream fills its 50 tags: CloudFormation's three aws: tags count against the limit, and
    # every other slot holds a template tag with its template value.
    listed = kin.list_tags_for_resource(ResourceARN=summary["StreamARN"])["Tags"]
    reserved = sorted(t["Key"] for t in listed if t["Key"].startswith("aws:"))
    assert reserved == ["aws:cloudformation:logical-id", "aws:cloudformation:stack-id",
                        "aws:cloudformation:stack-name"], (
        f"the accepted stream lists aws: tags {reserved!r}")
    own = {t["Key"]: t["Value"] for t in listed if not t["Key"].startswith("aws:")}
    strays = sorted(k for k, v in own.items() if at_limit.get(k) != v)
    assert (len(listed), len(own), strays) == (_LIMIT, _LIMIT - len(reserved), []), (
        f"the accepted stream lists {len(listed)} tags, {len(own)} of them its own, "
        f"{strays!r} not matching the template")

    over = ctx.unique_name("sim2real-tagcap-no-")
    no_stack = _launch(ctx, cfn, over, _labels(_LIMIT + 1))
    status = _wait_stack(cfn, no_stack)
    assert status == "ROLLBACK_COMPLETE", f"the {_LIMIT + 1}-tag stream stack finished {status!r}"
    seen = _feed_statuses(cfn, no_stack)
    assert ("CREATE_FAILED" in seen, "CREATE_COMPLETE" in seen) == (True, False), (
        f"the {_LIMIT + 1}-tag stream resource went through {seen!r}")
    resources = [(r["LogicalResourceId"], r["ResourceStatus"]) for r in
                 cfn.list_stack_resources(StackName=no_stack)["StackResourceSummaries"]]
    assert resources == [("Feed", "DELETE_COMPLETE")], (
        f"the rolled-back stack lists resources {resources!r}")
    got = _refused(lambda: kin.describe_stream_summary(StreamName=over))
    assert got == ("ResourceNotFoundException",
                   f"Stream {over} under account {ctx.account} not found."), (
        f"the refused stack's stream answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
