"""stack-query-naming-the-connect-traffic-distribution-group-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-query-naming-the-connect-traffic-distribution-group-type-rejected"
GROUP = "query-validation"
SERVICES = ["cloudformation", "resource-groups"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _wait_terminal(ctx, cfn, stack_id: str, cap: float) -> str:
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        status = _stack_status(cfn, stack_id)
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} when its wait ran out")
        time.sleep(2)


def _delete_stack(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _wait_terminal(ctx, cfn, stack_id, 300.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _members(rg, group: str) -> dict[str, str]:
    """ARN -> resource type of every resource ListGroupResources reports for ``group``."""
    found, token = {}, None
    while True:
        page = rg.list_group_resources(Group=group, **({"NextToken": token} if token else {}))
        for item in page["Resources"]:
            found[item["Identifier"]["ResourceArn"]] = item["Identifier"]["ResourceType"]
        token = page.get("NextToken")
        if not token:
            return found


def _members_until(ctx, rg, group: str, want: set[str]) -> dict[str, str]:
    """Poll the group until every ARN in ``want`` is a member; the last read is returned."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        got = _members(rg, group)
        if want <= set(got):
            return got
        if time.monotonic() > deadline:
            return got
        time.sleep(2)


def _group_names(rg) -> set[str]:
    names, token = set(), None
    while True:
        page = rg.list_groups(**({"NextToken": token} if token else {}))
        names.update(g["GroupName"] for g in page["GroupIdentifiers"])
        token = page.get("NextToken")
        if not token:
            return names


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack-based group query naming AWS::Connect::TrafficDistributionGroup is refused with BadRequestException, while a
    tag-based query naming it is accepted and the stack query naming the stack's topic works.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    cfn = ctx.client("cloudformation")
    rg = ctx.client("resource-groups")

    name = ctx.unique_name("sim2real-xsvc-tdgqry-")
    template = {
        "Resources": {"Topic": {"Type": "AWS::SNS::Topic"}},
        "Outputs": {"TopicArn": {"Value": {"Ref": "Topic"}}},
    }
    stack_id = cfn.create_stack(StackName=name, TemplateBody=json.dumps(template),
                                Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(ctx, cfn, sid))
    status = _wait_terminal(ctx, cfn, stack_id, 300.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    topic_arn = outputs["TopicArn"]
    topic_shape = rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}-Topic-[A-Za-z0-9]+"
    assert re.fullmatch(topic_shape, topic_arn), (
        f"the stack's TopicArn output (length {len(topic_arn)}) is not the stack-named topic's ARN shape"
    )

    def stack_query(resource_type: str) -> dict:
        return {"Type": "CLOUDFORMATION_STACK_1_0", "Query": json.dumps(
            {"ResourceTypeFilters": [resource_type], "StackIdentifier": stack_id})}

    # Legal neighbour: the same stack query naming a type stack-based groups support.
    control = f"{name}-topic"
    rg.create_group(Name=control, Tags={"sim2real": name}, ResourceQuery=stack_query("AWS::SNS::Topic"))
    ctx.on_cleanup(_teardown(lambda g=control: rg.delete_group(Group=g), "NotFoundException"))
    listed = _members_until(ctx, rg, control, {topic_arn})
    assert listed == {topic_arn: "AWS::SNS::Topic"}, f"the topic-typed stack group lists {listed!r}"

    # The type is one tag-based groups accept: the query is stored as sent.
    tag_query = {"Type": "TAG_FILTERS_1_0", "Query": json.dumps(
        {"ResourceTypeFilters": ["AWS::Connect::TrafficDistributionGroup"],
         "TagFilters": [{"Key": "sim2real", "Values": [name]}]})}
    by_tag = f"{name}-bytag"
    rg.create_group(Name=by_tag, Tags={"sim2real": name}, ResourceQuery=tag_query)
    ctx.on_cleanup(_teardown(lambda g=by_tag: rg.delete_group(Group=g), "NotFoundException"))
    stored = rg.get_group_query(Group=by_tag)["GroupQuery"]["ResourceQuery"]
    assert stored["Type"] == "TAG_FILTERS_1_0" and json.loads(stored["Query"]) == json.loads(
        tag_query["Query"]), f"GetGroupQuery returned {stored!r} for the tag-based group"

    refused = f"{name}-stack"
    ctx.on_cleanup(_teardown(lambda g=refused: rg.delete_group(Group=g), "NotFoundException"))
    got = _refusal(lambda: rg.create_group(
        Name=refused, Tags={"sim2real": name}, ResourceQuery=stack_query("AWS::Connect::TrafficDistributionGroup")))
    assert got == ("BadRequestException",
                   "Query not valid: One or more resource types are not valid: AWS::Connect::TrafficDistributionGroup"), (
        f"a stack query naming AWS::Connect::TrafficDistributionGroup was answered {got!r}"
    )
    # The control's appearance in ListGroups bounds the read that must not show the refused name.
    deadline = time.monotonic() + _budget(ctx, 60.0)
    names = _group_names(rg)
    while not {control, by_tag} <= names and time.monotonic() < deadline:
        time.sleep(2)
        names = _group_names(rg)
    assert {control, by_tag} <= names and refused not in names, (
        f"after the refusal ListGroups holds control={control in names!r}, "
        f"tag group={by_tag in names!r}, refused={refused in names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
