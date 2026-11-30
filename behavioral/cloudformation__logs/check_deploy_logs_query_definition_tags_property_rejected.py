"""deploy-logs-query-definition-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-query-definition-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_WAIT_S = 600
_QUERY = "fields @timestamp, @message | sort @timestamp desc | limit 20"


def _definition(name: str, with_tags: bool) -> str:
    props: dict = {"Name": name, "QueryString": _QUERY}
    if with_tags:
        props["Tags"] = [{"Key": "team", "Value": "observability"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Saved": {"Type": "AWS::Logs::QueryDefinition", "Properties": props}},
        "Outputs": {"SavedId": {"Value": {"Fn::GetAtt": ["Saved", "QueryDefinitionId"]}}},
    })


def _stack_at_rest(cfn, stack_id: str) -> dict:
    """The stack once its status is no longer *_IN_PROGRESS (REVIEW_IN_PROGRESS counts)."""
    stop = time.monotonic() + _WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack held {stack['StackStatus']!r} for {_WAIT_S}s")
        time.sleep(5)


def _change_set_at_rest(cfn, change_set_id: str) -> dict:
    stop = time.monotonic() + _WAIT_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > stop:
            raise AssertionError(f"change set held {cs['Status']!r} for {_WAIT_S}s")
        time.sleep(3)


def _propose(ctx, cfn, stack: str, body: str) -> tuple[str, dict]:
    """Create a CREATE change set (registering the stack's delete) and wait for it to settle."""
    made = cfn.create_change_set(StackName=stack, ChangeSetName=ctx.unique_name("qd-"),
                                 ChangeSetType="CREATE", TemplateBody=body,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda sid=made["StackId"]: _drop_stack(cfn, sid))
    return made["StackId"], _change_set_at_rest(cfn, made["Id"])


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _stack_at_rest(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished {final!r}")


def _validation_errors(cfn, stack_id: str, change_set_id: str) -> list[tuple]:
    found: list[tuple] = []
    args = {"StackName": stack_id, "ChangeSetName": change_set_id}
    while True:
        page = cfn.describe_events(**args)
        found.extend(
            (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationStatus"),
             e.get("ValidationPath"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
        )
        if not page.get("NextToken"):
            return found
        args["NextToken"] = page["NextToken"]


def _saved_named(logs, name: str) -> list[dict]:
    out: list[dict] = []
    args = {"queryDefinitionNamePrefix": name}
    while True:
        page = logs.describe_query_definitions(**args)
        out.extend(q for q in page["queryDefinitions"] if q["name"] == name)
        if not page.get("nextToken"):
            return out
        args["nextToken"] = page["nextToken"]


def _until_count(read, count: int):
    stop = time.monotonic() + 60
    while True:
        got = read()
        if len(got) == count or time.monotonic() > stop:
            return got
        time.sleep(2)


def _ignore_missing(undo, *missing: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A QueryDefinition is not taggable: a template giving it Tags fails change-set validation at
    that property and saves nothing, while the same definition without Tags deploys and is saved.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    plain = ctx.unique_name("sim2real-xsvc-qd-plain-")
    tagged = ctx.unique_name("sim2real-xsvc-qd-tagged-")

    stack_id, cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-qdplain-"),
                            _definition(plain, with_tags=False))
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set without Tags settled as {(cs['Status'], cs['ExecutionStatus'])!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs["ChangeSetId"])
    stack = _stack_at_rest(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"stack ended {stack['StackStatus']!r}"
    saved = _until_count(lambda: _saved_named(logs, plain), 1)
    assert len(saved) == 1, f"{len(saved)} saved queries carry the stack's definition name"
    ctx.on_cleanup(_ignore_missing(
        lambda qid=saved[0]["queryDefinitionId"]: logs.delete_query_definition(queryDefinitionId=qid),
        "ResourceNotFoundException"))
    assert saved[0]["queryString"] == _QUERY, f"saved query string {saved[0]['queryString']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert outputs.get("SavedId") == saved[0]["queryDefinitionId"], (
        "GetAtt QueryDefinitionId does not name the saved query definition"
    )

    bad_stack_id, bad = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-qdtagged-"),
                                 _definition(tagged, with_tags=True))
    assert (bad["Status"], bad["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"change set with Tags settled as {(bad['Status'], bad['ExecutionStatus'])!r}"
    )
    errors = _validation_errors(cfn, bad_stack_id, bad["ChangeSetId"])
    assert errors == [("Saved", "AWS::Logs::QueryDefinition", "FAILED", "/Resources/Saved/Properties/Tags")], (
        f"validation errors of the tagged change set: {errors!r}"
    )
    status = cfn.describe_stacks(StackName=bad_stack_id)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the refused change set left its stack {status!r}"
    assert _saved_named(logs, tagged) == [], "a query definition was saved from the refused template"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
