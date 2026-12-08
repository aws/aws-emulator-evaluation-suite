"""deploy-lambda-code-signing-config-id-set-in-template-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-code-signing-config-id-set-in-template-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_ID_SHAPE = re.compile(r"csc-[a-z0-9]{17}")


def _doc(description: str, preset_id: str | None = None) -> str:
    """One code signing config in Warn mode; ``preset_id`` writes its read-only id property."""
    props = {
        "Description": description,
        "AllowedPublishers": {"SigningProfileVersionArns": [{"Fn::Sub": (
            "arn:${AWS::Partition}:signer:${AWS::Region}:${AWS::AccountId}"
            ":/signing-profiles/sim2realcscid/abcdef0123")}]},
        "CodeSigningPolicies": {"UntrustedArtifactOnDeployment": "Warn"},
        "Tags": _MARK,
    }
    if preset_id is not None:
        props["CodeSigningConfigId"] = preset_id
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Signing": {"Type": "AWS::Lambda::CodeSigningConfig", "Properties": props}},
        "Outputs": {
            "Ident": {"Value": {"Fn::GetAtt": ["Signing", "CodeSigningConfigId"]}},
            "Handle": {"Value": {"Ref": "Signing"}},
        },
    })


def _settle(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """The stack's status once it leaves every *_IN_PROGRESS state."""
    end = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _failed_resources(cfn, stack_id: str) -> list:
    """(logical id, reason) of each resource the stack reported CREATE_FAILED."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason") or "")
            for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for e in page["StackEvents"]
            if e["ResourceStatus"] == "CREATE_FAILED" and e["PhysicalResourceId"] != stack_id]


def _configs_described(lam, description: str) -> list:
    """ARNs of every code signing config whose description is ``description``."""
    return [c["CodeSigningConfigArn"]
            for page in lam.get_paginator("list_code_signing_configs").paginate()
            for c in page["CodeSigningConfigs"] if c.get("Description") == description]


def _drop_configs(lam, description: str) -> None:
    """Remove any config this check's refused stack might have left under its own description."""
    for arn in _configs_described(lam, description):
        try:
            lam.delete_code_signing_config(CodeSigningConfigArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CodeSigningConfigId of AWS::Lambda::CodeSigningConfig is read-only: a stack writing it fails
    to create the config and rolls back, while GetAtt reads the id Lambda assigned.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-codesigningconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    # Control: the config without the id property; GetAtt reports the id Lambda minted.
    good_desc = ctx.unique_name("sim2real-xsvc-cscid-ok-")
    ctx.on_cleanup(lambda: _drop_configs(lam, good_desc))
    good = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cscid-ok-"),
                            TemplateBody=_doc(good_desc), Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda sid=good: _remove_stack(cfn, sid))
    status = _settle(cfn, good)
    assert status == "CREATE_COMPLETE", f"the control stack ended {status!r}"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=good)["Stacks"][0]["Outputs"]}
    live = lam.get_code_signing_config(CodeSigningConfigArn=outs["Handle"])["CodeSigningConfig"]
    assert _ID_SHAPE.fullmatch(outs["Ident"]), f"GetAtt id has shape {outs['Ident']!r}"
    assert (live["CodeSigningConfigId"], live["Description"]) == (outs["Ident"], good_desc), (
        f"Lambda reads id match {live['CodeSigningConfigId'] == outs['Ident']!r}, "
        f"description {live['Description']!r}")
    assert live["CodeSigningConfigArn"].endswith(f":code-signing-config:{outs['Ident']}"), (
        "the config ARN does not end with the id GetAtt reported")

    # Break one thing: the same template writing the read-only id.
    bad_desc = ctx.unique_name("sim2real-xsvc-cscid-bad-")
    ctx.on_cleanup(lambda: _drop_configs(lam, bad_desc))
    bad = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cscid-bad-"),
                           TemplateBody=_doc(bad_desc, preset_id="csc-0123456789abcdefg"),
                           Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda sid=bad: _remove_stack(cfn, sid))
    status = _settle(cfn, bad)
    assert status == "ROLLBACK_COMPLETE", f"the stack writing the id ended {status!r}"
    failed = _failed_resources(cfn, bad)
    assert [lid for lid, _ in failed] == ["Signing"], (
        f"resources that failed to create: {[lid for lid, _ in failed]!r}, expected ['Signing']")
    assert "HandlerErrorCode: InvalidRequest" in failed[0][1], (
        f"the config's failure carries no InvalidRequest handler code: {failed[0][1]!r}")

    # Absent: Lambda holds no config under the refused stack's description.
    leaked = _configs_described(lam, bad_desc)
    assert leaked == [], f"{len(leaked)} config(s) exist under the refused description"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
