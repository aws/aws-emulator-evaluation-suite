"""deploy-import-of-queuepolicy-rejected-while-its-queue-imports."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-import-of-queuepolicy-rejected-while-its-queue-imports"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _guard(undo, *gone: str):
    """Cleanup wrapper: only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _discard_review_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _computed(cfn, cs_id: str, budget_s: float = 120.0) -> dict:
    """DescribeChangeSet once the change set has left its pending states."""
    deadline = time.monotonic() + budget_s
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"import change set still {cs['Status']!r} after {budget_s}s")
        time.sleep(3)


def _body(queue_name: str, with_policy: bool) -> str:
    resources = {"Adopted": {"Type": "AWS::SQS::Queue", "DeletionPolicy": "Retain",
                             "Properties": {"QueueName": queue_name}}}
    if with_policy:
        resources["Grant"] = {
            "Type": "AWS::SQS::QueuePolicy", "DeletionPolicy": "Retain",
            "Properties": {
                "Queues": [{"Ref": "Adopted"}],
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Sid": "ImportProbe", "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "sqs:SendMessage", "Resource": {"Fn::GetAtt": ["Adopted", "Arn"]},
                }]},
            },
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::SQS::QueuePolicy cannot be imported: an IMPORT change set naming it is refused at once
    and leaves no stack behind, while the same import of only its queue computes a change set."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    queue_name = ctx.unique_name("sim2real-xsvc-import-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": "cfn-import-queuepolicy"})["QueueUrl"]
    ctx.on_cleanup(_guard(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    adopt = {"ResourceType": "AWS::SQS::Queue", "LogicalResourceId": "Adopted",
             "ResourceIdentifier": {"QueueUrl": url}}

    refused = ctx.unique_name("sim2real-xsvc-imp-no-")
    # registered first: an import wrongly accepted leaves a review stack under this name
    ctx.on_cleanup(_guard(lambda s=refused: _discard_review_stack(cfn, s), "ValidationError"))
    got =_refusal(lambda: cfn.create_change_set(
        StackName=refused, ChangeSetName=ctx.unique_name("sim2real-xsvc-adopt-"),
        ChangeSetType="IMPORT", TemplateBody=_body(queue_name, with_policy=True),
        ResourcesToImport=[adopt, {"ResourceType": "AWS::SQS::QueuePolicy",
                                   "LogicalResourceId": "Grant",
                                   "ResourceIdentifier": {"Id": "sim2real-import-probe"}}]))
    assert got == ("ValidationError",
                   "ResourceTypes [AWS::SQS::QueuePolicy] are not supported for Import"), f"importing a QueuePolicy was answered {got!r}"

    absent = _refusal(lambda: cfn.describe_stacks(StackName=refused))
    assert absent == ("ValidationError", f"Stack with id {refused} does not exist"), (
        f"the refused import must leave no stack behind, DescribeStacks answered {absent!r}")
    control = ctx.unique_name("sim2real-xsvc-imp-ok-")
    ok = cfn.create_change_set(
        StackName=control, ChangeSetName=ctx.unique_name("sim2real-xsvc-adopt-"),
        ChangeSetType="IMPORT", TemplateBody=_body(queue_name, with_policy=False),
        ResourcesToImport=[adopt])
    ctx.on_cleanup(_guard(lambda s=ok["StackId"]: _discard_review_stack(cfn, s), "ValidationError"))
    cs = _computed(cfn, ok["Id"])
    planned = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
               for c in cs.get("Changes", [])]
    assert (cs["Status"], planned) == ("CREATE_COMPLETE", [("Adopted", "Import")]), (
        f"importing the queue alone must compute one Import change, got {cs['Status']!r} "
        f"{cs.get('StatusReason')!r} {planned!r}")

    tags_now = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert tags_now == {"sim2real": "cfn-import-queuepolicy"}, (
        f"neither import may touch the queue's tags, they are {tags_now!r}")
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
    assert "Policy" not in attrs, f"the refused import attached a Policy: {attrs.get('Policy')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
