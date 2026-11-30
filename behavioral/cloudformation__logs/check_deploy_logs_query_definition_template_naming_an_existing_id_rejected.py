"""deploy-logs-query-definition-template-naming-an-existing-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-query-definition-template-naming-an-existing-id-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_SETTLE_S = 600
_INSIGHTS = "fields @message | filter @message like /ERROR/ | stats count() by bin(5m)"


def _doc(name: str, preset_id: str | None) -> str:
    props: dict = {"Name": name, "QueryString": _INSIGHTS}
    if preset_id is not None:
        props["QueryDefinitionId"] = preset_id
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Insight": {"Type": "AWS::Logs::QueryDefinition", "Properties": props}},
        "Outputs": {"MintedId": {"Value": {"Fn::GetAtt": ["Insight", "QueryDefinitionId"]}}},
    })


def _done(cfn, stack_id: str) -> dict:
    """Describe the stack until its status stops ending in _IN_PROGRESS."""
    limit = time.monotonic() + _SETTLE_S
    while True:
        desc = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not desc["StackStatus"].endswith("_IN_PROGRESS"):
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"stack sat in {desc['StackStatus']!r} past {_SETTLE_S}s")
        time.sleep(5)


def _planned(cfn, change_set_id: str) -> dict:
    limit = time.monotonic() + _SETTLE_S
    while True:
        plan = cfn.describe_change_set(ChangeSetName=change_set_id)
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return plan
        if time.monotonic() > limit:
            raise AssertionError(f"change set sat in {plan['Status']!r} past {_SETTLE_S}s")
        time.sleep(3)


def _gone(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    end = _done(cfn, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete came to rest at {end!r}")


def _plan_create(ctx, cfn, body: str) -> tuple[str, dict]:
    out = cfn.create_change_set(StackName=ctx.unique_name("sim2real-xsvc-qdid-"),
                                ChangeSetName=ctx.unique_name("plan-"), ChangeSetType="CREATE",
                                TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda sid=out["StackId"]: _gone(cfn, sid))
    return out["StackId"], _planned(cfn, out["Id"])


def _validation_rows(cfn, stack_id: str, change_set_id: str) -> list[tuple]:
    rows: list[tuple] = []
    token = None
    while True:
        args = {"StackName": stack_id, "ChangeSetName": change_set_id}
        if token:
            args["NextToken"] = token
        page = cfn.describe_events(**args)
        rows += [(ev.get("LogicalResourceId"), ev.get("ValidationName"), ev.get("ValidationStatus"),
                  ev.get("ValidationPath"))
                 for ev in page["OperationEvents"] if ev.get("EventType") == "VALIDATION_ERROR"]
        token = page.get("NextToken")
        if not token:
            return rows


def _by_name(logs, name: str) -> list[dict]:
    found: list[dict] = []
    token = None
    while True:
        args = {"queryDefinitionNamePrefix": name}
        if token:
            args["nextToken"] = token
        page = logs.describe_query_definitions(**args)
        found += [d for d in page["queryDefinitions"] if d["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found


def _wait_for_one(logs, name: str) -> list[dict]:
    limit = time.monotonic() + 60
    while True:
        found = _by_name(logs, name)
        if len(found) == 1 or time.monotonic() > limit:
            return found
        time.sleep(2)


def _delete_definition(logs, qid: str):
    def undo() -> None:
        try:
            logs.delete_query_definition(queryDefinitionId=qid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template QueryDefinitionId naming a definition that already exists fails change-set
    validation and changes nothing; omitting it deploys with a service-minted id read by GetAtt.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    first_name = ctx.unique_name("sim2real-xsvc-qdid-first-")
    second_name = ctx.unique_name("sim2real-xsvc-qdid-second-")

    first_stack, plan = _plan_create(ctx, cfn, _doc(first_name, None))
    assert (plan["Status"], plan["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"first plan came to rest as {(plan['Status'], plan['ExecutionStatus'])!r}"
    )
    cfn.execute_change_set(ChangeSetName=plan["ChangeSetId"])
    desc = _done(cfn, first_stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", f"first stack came to rest at {desc['StackStatus']!r}"
    found = _wait_for_one(logs, first_name)
    assert len(found) == 1, f"{len(found)} query definitions carry the first stack's name"
    first_id = found[0]["queryDefinitionId"]
    ctx.on_cleanup(_delete_definition(logs, first_id))
    outputs = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    assert outputs.get("MintedId") == first_id, "GetAtt QueryDefinitionId is not the minted id"

    # The second template names the first definition's id for a definition of its own.
    second_stack, plan = _plan_create(ctx, cfn, _doc(second_name, first_id))
    assert (plan["Status"], plan["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"plan naming an existing id came to rest as {(plan['Status'], plan['ExecutionStatus'])!r}"
    )
    rows = _validation_rows(cfn, second_stack, plan["ChangeSetId"])
    assert rows == [("Insight", "NAME_CONFLICT_VALIDATION", "FAILED", "/Resources/Insight")], (
        f"validation errors of the plan naming an existing id: {rows!r}"
    )
    status = cfn.describe_stacks(StackName=second_stack)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the refused plan left its stack at {status!r}"
    assert _by_name(logs, second_name) == [], "a definition was saved under the refused plan's name"
    kept = _by_name(logs, first_name)
    assert [(d["queryDefinitionId"] == first_id, d["queryString"]) for d in kept] == [
        (True, _INSIGHTS)
    ], "the definition whose id the refused plan named was changed or lost"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
