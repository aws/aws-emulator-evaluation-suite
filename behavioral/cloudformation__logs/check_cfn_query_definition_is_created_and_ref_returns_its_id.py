"""cfn-query-definition-is-created-and-ref-returns-its-id."""
from __future__ import annotations

import json
import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-query-definition-is-created-and-ref-returns-its-id"
GROUP = "deploy"
SERVICES = ['cloudformation', 'logs']


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """Bounded retry on an observable condition. RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _stack(ctx, cfn, name: str, template: dict) -> None:
    cfn.create_stack(StackName=name, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, name))
    _await_stack(cfn, name, "CREATE_COMPLETE")


def _await_stack(cfn, name: str, want: str) -> dict:
    stack = _poll_until(
        lambda: cfn.describe_stacks(StackName=name)["Stacks"][0],
        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
        timeout_s=600.0, interval_s=3.0, description=f"stack {name} leaves *_IN_PROGRESS",
    )
    if stack["StackStatus"] != want:
        failed = [e.get("ResourceStatusReason") for e in cfn.describe_stack_events(StackName=name)["StackEvents"]
                  if e["ResourceStatus"].endswith("_FAILED")]
        raise AssertionError(f"stack {name} ended {stack['StackStatus']!r}, expected {want}: {failed!r}")
    return stack


def _delete_stack(cfn, name: str) -> None:
    try:
        cfn.delete_stack(StackName=name)
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return
        raise
    status = _poll_until(
        lambda: _status(cfn, name),
        lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
        timeout_s=600.0, interval_s=3.0, description=f"stack {name} deleted",
    )
    if status != "DELETE_COMPLETE":
        raise RuntimeError(f"stack {name} ended {status}")


def _status(cfn, name: str) -> str:
    """The stack's status; a stack that no longer resolves by name has finished deleting."""
    try:
        return cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return "DELETE_COMPLETE"
        raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack with AWS::Logs::QueryDefinition creates a definition DescribeQueryDefinitions can
    see, Ref and GetAtt QueryDefinitionId both return its id, and stack delete removes it."""
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-cfnqd-")
    template = {
        "Resources": {
            "Group": {"Type": "AWS::Logs::LogGroup", "Properties": {"LogGroupName": f"/sim2real/{name}"}},
            "Query": {"Type": "AWS::Logs::QueryDefinition", "Properties": {
                "Name": name, "QueryString": "fields @timestamp, @message | sort @timestamp desc",
                "LogGroupNames": [{"Ref": "Group"}]}},
        },
        "Outputs": {"Ref": {"Value": {"Ref": "Query"}},
                    "Id": {"Value": {"Fn::GetAtt": ["Query", "QueryDefinitionId"]}}},
    }
    _stack(ctx, cfn, name, template)
    out = {o["OutputKey"]: o["OutputValue"] for o in cfn.describe_stacks(StackName=name)["Stacks"][0]["Outputs"]}
    defs = logs.describe_query_definitions(queryDefinitionNamePrefix=name)["queryDefinitions"]
    assert len(defs) == 1, f"DescribeQueryDefinitions found {defs!r} for the stack's definition {name!r}"
    assert defs[0]["logGroupNames"] == [f"/sim2real/{name}"], f"definition {defs[0]!r}"
    qid = defs[0]["queryDefinitionId"]
    assert out["Ref"] == qid and out["Id"] == qid, f"Ref={out['Ref']!r} GetAtt={out['Id']!r}; the id is {qid!r}"
    _delete_stack(cfn, name)
    gone = logs.describe_query_definitions(queryDefinitionNamePrefix=name)["queryDefinitions"]
    assert gone == [], f"stack delete left {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
