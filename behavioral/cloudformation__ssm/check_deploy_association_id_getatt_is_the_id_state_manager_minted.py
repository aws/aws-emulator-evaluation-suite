"""deploy-association-id-getatt-is-the-id-state-manager-minted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-association-id-getatt-is-the-id-state-manager-minted"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
         "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
         "UPDATE_ROLLBACK_FAILED"}


def _settle(cfn, stack_id: str, ctx) -> str:
    """Poll the stack until its status is terminal; REVIEW_IN_PROGRESS is not."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(300.0, left - 60.0) if left else 300.0)
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        time.sleep(2)
    raise AssertionError(f"stack never reached a terminal status; last seen {status!r}")


def _drop_stack(cfn, stack_id: str, ctx) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, ctx)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _template(doc_name: str, assoc_name: str, tag_value: str) -> str:
    command_doc = {
        "schemaVersion": "2.2",
        "description": "Prints a fixed line.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "say",
                       "inputs": {"runCommand": ["echo state-manager-getatt"]}}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Doc": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": doc_name, "DocumentType": "Command", "Content": command_doc,
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "Assoc": {"Type": "AWS::SSM::Association", "Properties": {
                "Name": {"Ref": "Doc"},
                "AssociationName": assoc_name,
                "Targets": [{"Key": "tag:sim2real-assoc-getatt", "Values": [tag_value]}],
                "ScheduleExpression": "cron(0 4 ? * SUN *)",
                "ApplyOnlyAtCronInterval": True,
            }},
        },
        "Outputs": {
            "ByGetAtt": {"Value": {"Fn::GetAtt": ["Assoc", "AssociationId"]}},
            "ByRef": {"Value": {"Ref": "Assoc"}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AWS::SSM::Association exposes AssociationId through Fn::GetAtt and Ref as the id State
    Manager minted: SSM finds the association by it, and after the stack deletes it, that id is gone.
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-xsvc-assocga-doc-")
    assoc_name = ctx.unique_name("sim2real-xsvc-assocga-")

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-assocga-stk-"),
        TemplateBody=_template(doc_name, assoc_name, ctx.unique_name("nomatch-")),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid, ctx))
    status = _settle(cfn, stack_id, ctx)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it ended {status!r}"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    assoc_id = outputs.get("ByGetAtt", "")
    assert _UUID.match(assoc_id), f"GetAtt AssociationId must be a lowercase UUID; got {assoc_id!r}"
    assert outputs.get("ByRef") == assoc_id, (
        f"Ref and GetAtt AssociationId must name one id; Ref gave {outputs.get('ByRef')!r}")

    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Assoc")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == assoc_id, (
        f"the stack's physical id for the association must be the GetAtt value; got {physical!r}")

    desc = ssm.describe_association(AssociationId=assoc_id)["AssociationDescription"]
    assert (desc["AssociationId"], desc["AssociationName"], desc["Name"]) == (
        assoc_id, assoc_name, doc_name), (
        "SSM must read the association by the GetAtt id with the template's name and document; got "
        f"{(desc.get('AssociationName'), desc.get('Name'))!r}")

    listed = [a["AssociationId"]
              for page in ssm.get_paginator("list_associations").paginate(
                  AssociationFilterList=[{"key": "AssociationName", "value": assoc_name}])
              for a in page["Associations"]]
    assert listed == [assoc_id], (
        f"ListAssociations by the template's name must return exactly the GetAtt id; got {len(listed)} ids")

    _drop_stack(cfn, stack_id, ctx)
    code, message = _refusal(lambda: ssm.describe_association(AssociationId=assoc_id))
    got = (code, message.replace(assoc_id, "<id>"))
    assert got == ("AssociationDoesNotExist", "Association <id> does not exist."), (
        f"the deleted stack's association id must no longer resolve; got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
