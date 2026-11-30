"""deploy-cfn-kinesis-resourcepolicy-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-resourcepolicy-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_ACTIONS = ["kinesis:DescribeStreamSummary", "kinesis:ListShards"]


def _template(stream: str, *, policy_tags: list | None) -> str:
    policy_props = {
        "ResourceArn": {"Fn::GetAtt": ["Stream", "Arn"]},
        "ResourcePolicy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "ReadOwnAccount",
                "Effect": "Allow",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": _ACTIONS,
                "Resource": {"Fn::GetAtt": ["Stream", "Arn"]},
            }],
        },
    }
    if policy_tags is not None:
        policy_props["Tags"] = policy_tags
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Stream": {"Type": "AWS::Kinesis::Stream",
                       "Properties": {"Name": stream, "ShardCount": 1}},
            "Policy": {"Type": "AWS::Kinesis::ResourcePolicy", "Properties": policy_props},
        },
        "Outputs": {"StreamArn": {"Value": {"Fn::GetAtt": ["Stream", "Arn"]}}},
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _settled(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """The first stack status that is neither in progress nor awaiting review."""
    end = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled(cfn, stack_id, 600.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _validation_failures(cfn, stack_id: str) -> list[tuple]:
    """Structured fields of every VALIDATION_ERROR event; the free-text reason is left out."""
    rows, kw = [], {"StackName": stack_id}
    while True:
        page = cfn.describe_events(**kw)
        rows += [(e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
                  e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


def _launch(ctx, cfn, stream: str, policy_tags) -> str:
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-rptag-stack-"),
        TemplateBody=_template(stream, policy_tags=policy_tags),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    return stack_id


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Kinesis ResourcePolicy is not taggable: a template giving it Tags fails property
    validation before its stream is provisioned, while the same template without them attaches
    the policy Kinesis returns from GetResourcePolicy and the stack's tags reach the stream."""
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")

    refused_stream = ctx.unique_name("sim2real-rptag-no-")
    refused = _launch(ctx, cfn, refused_stream, [{"Key": "team", "Value": "streams"}])
    status = _settled(cfn, refused)
    assert status == "ROLLBACK_COMPLETE", f"a ResourcePolicy with Tags ended {status!r}"
    rows = _validation_failures(cfn, refused)
    want = [("Policy", "AWS::Kinesis::ResourcePolicy", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Policy/Properties/Tags")]
    assert rows == want, f"validation failures {rows!r}, expected {want!r}"
    listed = cfn.list_stack_resources(StackName=refused)["StackResourceSummaries"]
    assert listed == [], f"the refused stack lists resources {listed!r}"
    got = _refusal(lambda: kin.describe_stream_summary(StreamName=refused_stream))
    assert got == ("ResourceNotFoundException",
                   f"Stream {refused_stream} under account {ctx.account} not found."), (
        f"the refused stack's stream answered {got!r}")

    # Legal neighbour: the same policy without Tags attaches.
    stream = ctx.unique_name("sim2real-rptag-ok-")
    accepted = _launch(ctx, cfn, stream, None)
    status = _settled(cfn, accepted)
    assert status == "CREATE_COMPLETE", f"the untagged ResourcePolicy stack ended {status!r}"
    arn = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    doc = json.loads(kin.get_resource_policy(ResourceARN=arn)["Policy"])
    stmts = [(s.get("Sid"), s.get("Effect"), s.get("Principal"), sorted(s.get("Action", [])),
              s.get("Resource")) for s in doc["Statement"]]
    root = f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"
    assert stmts == [("ReadOwnAccount", "Allow", {"AWS": root}, sorted(_ACTIONS), arn)], (
        f"GetResourcePolicy returned statements {stmts!r}")
    stream_tags = {t["Key"]: t["Value"] for t in kin.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert stream_tags.get("sim2real") == CHECK, (
        f"the stack tag did not reach the taggable stream: {sorted(stream_tags)!r}")

    _remove_stack(cfn, accepted)
    got = _refusal(lambda: kin.get_resource_policy(ResourceARN=arn))
    assert got == ("ResourceNotFoundException",
                   f"Stream {stream} under account {ctx.account} not found."), (
        f"GetResourcePolicy after the stack delete answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
