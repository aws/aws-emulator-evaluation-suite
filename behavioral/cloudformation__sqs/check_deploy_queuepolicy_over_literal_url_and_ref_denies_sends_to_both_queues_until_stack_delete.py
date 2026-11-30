"""deploy-queuepolicy-over-literal-url-and-ref-denies-sends-to-both-queues-until-stack-delete."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queuepolicy-over-literal-url-and-ref-denies-sends-to-both-queues-until-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_LABEL = "qpol-literal-and-ref"
_SIDS = ("DenySendLiteral", "DenySendBuilt")
_STACK_DEADLINE_S = 600.0
_SETTLED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
            "DELETE_COMPLETE", "DELETE_FAILED"}
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_GONE = (_GONE_QUEUE, "The specified queue does not exist.")
_ACCEPTED = ("accepted", "")


def _budget_s(ctx, cap_s):
    """cap_s, bounded by what the runner has left less a margin for the wait's own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _stack_status(ctx, cfn, stack_id, done):
    """Poll DescribeStacks by id until its status is in ``done``; return that status."""
    deadline = time.monotonic() + _budget_s(ctx, _STACK_DEADLINE_S)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        assert time.monotonic() < deadline, f"stack {stack_id} still {status!r}"
        time.sleep(2)


def _remove_stack(ctx, cfn, stack_id):
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(ctx, cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _send_outcome(sqs, url):
    """``_ACCEPTED`` when SendMessage succeeds, else the refusal's ``(code, message)``."""
    try:
        sqs.send_message(QueueUrl=url, MessageBody="probe")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return _ACCEPTED


def _until(ctx, probe, accept, what):
    """Call ``probe`` with backoff from 1 s until ``accept`` holds; return the last result."""
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    pause = 1.0
    for _ in range(25):
        got = probe()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError(f"{what}; last result {got!r}")


def _policy_sids(sqs, url):
    raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
    return [s.get("Sid") for s in json.loads(raw["Policy"])["Statement"]] if "Policy" in raw else []


def _deny(sid, resource):
    """A statement refusing SendMessage on ``resource`` to every principal of this account."""
    return {"Sid": sid, "Effect": "Deny",
            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
            "Action": "sqs:SendMessage", "Resource": resource}


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A QueuePolicy whose Queues lists a literal queue URL and a Ref applies its Deny to both
    queues, so SendMessage is refused on each; deleting the stack lifts it from the literal one.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queuepolicy.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    # The refusal names the calling principal and the queue; both are compared as placeholders.
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    literal_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-literal-"),
                                   tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(lambda: _drop_queue(sqs, literal_url))
    literal_arn = _arn_of(sqs, literal_url)
    first = _send_outcome(sqs, literal_url)
    assert first == _ACCEPTED, f"the literal queue must accept a send first, got {first!r}"

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Built": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": ctx.unique_name("sim2real-xsvc-built-"),
                "Tags": [{"Key": "sim2real", "Value": _LABEL}]}},
            "DenySend": {"Type": "AWS::SQS::QueuePolicy", "Properties": {
                "Queues": [literal_url, {"Ref": "Built"}],
                # SQS takes exactly one Resource per statement, so one Deny per queue.
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                    _deny(_SIDS[0], literal_arn), _deny(_SIDS[1], {"Fn::GetAtt": ["Built", "Arn"]}),
                ]}}},
        },
        "Outputs": {"BuiltUrl": {"Value": {"Ref": "Built"}}},
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-qpol-"), TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": _LABEL}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))
    status = _stack_status(ctx, cfn, stack_id, _SETTLED)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected 'CREATE_COMPLETE'"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    built_url = outputs["BuiltUrl"]

    for which, url in (("literal", literal_url), ("referenced", built_url)):
        sids = _policy_sids(sqs, url)
        assert sids == list(_SIDS), f"the {which} queue's Policy has Sids {sids!r}, want {_SIDS!r}"
        got = _until(ctx, lambda u=url: _send_outcome(sqs, u), lambda r: r != _ACCEPTED,
                     f"SendMessage to the {which} queue was never refused by the Deny")
        queue_arn = literal_arn if which == "literal" else _arn_of(sqs, url)
        assert queue_arn in got[1], f"the {which} refusal should name its queue: {got!r}"
        masked = (got[0], got[1].replace(caller, "<caller>").replace(queue_arn, "<queue-arn>"))
        want = ("AccessDenied", "User: <caller> is not authorized to perform: sqs:sendmessage "
                                "on resource: <queue-arn> with an explicit deny in a "
                                "resource-based policy")
        assert masked == want, (
            f"the {which} queue should refuse SendMessage with {want!r}, got {masked!r}")

    _remove_stack(ctx, cfn, stack_id)
    _until(ctx, lambda: _policy_sids(sqs, literal_url), lambda sids: sids == [],
           "deleting the stack never removed the literal queue's policy")
    _until(ctx, lambda: _send_outcome(sqs, literal_url), lambda r: r == _ACCEPTED,
           "the literal queue never accepted SendMessage again after the stack was deleted")
    code = _until(ctx, lambda: _queue_url_code(sqs, built_url), lambda c: c != _ACCEPTED,
                  "the stack's own queue is still reachable after the stack was deleted")
    assert code == _GONE, f"the deleted stack's queue should answer {_GONE!r}, got {code!r}"


def _queue_url_code(sqs, url):
    """GetQueueAttributes' ``(code, message)`` refusal for ``url``, or ``_ACCEPTED``."""
    try:
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return _ACCEPTED


def _drop_queue(sqs, url):
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE_QUEUE:
            raise


def _arn_of(sqs, url):
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
