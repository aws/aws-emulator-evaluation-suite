"""describe-stack-refactor-returns-the-description-and-stacks-it-was-created-with."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "describe-stack-refactor-returns-the-description-and-stacks-it-was-created-with"
GROUP = "relation"
SERVICES = ["cloudformation"]

_TOPIC = {"Type": "AWS::SNS::Topic", "Properties": {}}
_HANDLE = {"Type": "AWS::CloudFormation::WaitConditionHandle"}


def _template(resources):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _wait(probe, done, ctx, what):
    budget = min(600.0, max(30.0, (ctx.time_left() or 600.0) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {got!r} after {budget:.0f}s")
        time.sleep(2)


def _status(cfn, stack_id):
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove_stack(cfn, stack_id, ctx):
    cfn.delete_stack(StackName=stack_id)
    end = _wait(lambda: _status(cfn, stack_id), lambda s: not s.endswith("_IN_PROGRESS"), ctx,
                "stack delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {end!r}")


def _retire(cfn, refactor_id, stack_ids, ctx):
    """A refactor has no delete of its own; it is retired by deleting the stacks it names."""
    assert refactor_id, "no refactor to retire"
    for sid in stack_ids:
        _remove_stack(cfn, sid, ctx)


def _listed(cfn, refactor_id):
    token = None
    for _ in range(100):
        resp = cfn.list_stack_refactors(**({"NextToken": token} if token else {}))
        for summary in resp["StackRefactorSummaries"]:
            if summary["StackRefactorId"] == refactor_id:
                return summary
        token = resp.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListStackRefactors kept issuing NextToken past 100 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack refactor created to move a topic between two stacks reads back, through
    DescribeStackRefactor and ListStackRefactors, with the Description it was given and both stacks,
    and while unexecuted it leaves the topic in its source stack.
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]
    giver, taker = ctx.unique_name("sim2real-rfsrc-"), ctx.unique_name("sim2real-rfdst-")

    giver_id = cfn.create_stack(StackName=giver, Tags=tags_,
                                TemplateBody=_template({"Kept": _TOPIC, "Moved": _TOPIC}))["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, giver_id, ctx))
    taker_id = cfn.create_stack(StackName=taker, Tags=tags_,
                                TemplateBody=_template({"Anchor": _HANDLE}))["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, taker_id, ctx))
    for sid in (giver_id, taker_id):
        end = _wait(lambda s=sid: _status(cfn, s), lambda s: not s.endswith("_IN_PROGRESS"), ctx,
                    "stack create")
        assert end == "CREATE_COMPLETE", f"stack creation ended {end!r}"
    moved_arn = cfn.describe_stack_resource(
        StackName=giver_id, LogicalResourceId="Moved")["StackResourceDetail"]["PhysicalResourceId"]
    owner = sns.get_topic_attributes(TopicArn=moved_arn)["Attributes"]["Owner"]
    assert owner == ctx.account, "the stack's topic is not owned by the caller's account"

    blurb = f"move one topic between stacks {giver[-12:]}"
    refactor_id = cfn.create_stack_refactor(
        Description=blurb,
        StackDefinitions=[
            {"StackName": giver, "TemplateBody": _template({"Kept": _TOPIC})},
            {"StackName": taker, "TemplateBody": _template({"Anchor": _HANDLE, "Moved": _TOPIC})},
        ],
    )["StackRefactorId"]
    ctx.on_cleanup(lambda: _retire(cfn, refactor_id, (giver_id, taker_id), ctx))

    described = _wait(lambda: cfn.describe_stack_refactor(StackRefactorId=refactor_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"), ctx,
                      "refactor validation")
    assert described["Status"] == "CREATE_COMPLETE", f"refactor creation ended {described['Status']!r}"
    assert described["StackRefactorId"] == refactor_id, "DescribeStackRefactor names another refactor"
    assert described["Description"] == blurb, f"Description read back {described['Description']!r}, set {blurb!r}"
    assert sorted(described["StackIds"]) == sorted([giver_id, taker_id]), (
        f"StackIds holds {len(described['StackIds'])} id(s), not exactly the two stacks defined"
    )
    assert described["ExecutionStatus"] == "AVAILABLE", (
        f"an unexecuted refactor reads ExecutionStatus {described['ExecutionStatus']!r}"
    )

    summary = _wait(lambda: _listed(cfn, refactor_id), bool, ctx, "refactor in ListStackRefactors")
    pair = (summary["Description"], summary["Status"], summary["ExecutionStatus"])
    assert pair == (blurb, "CREATE_COMPLETE", "AVAILABLE"), f"ListStackRefactors summary reads {pair!r}"

    still = cfn.describe_stack_resource(
        StackName=giver_id, LogicalResourceId="Moved")["StackResourceDetail"]["PhysicalResourceId"]
    assert still == moved_arn, "an unexecuted refactor moved the topic out of its source stack"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
