"""deploy-key-pair-name-parameter-naming-no-key-rejected-until-the-key-exists."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-key-pair-name-parameter-naming-no-key-rejected-until-the-key-exists"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_ENDED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {
        "KeyName": {"Type": "AWS::EC2::KeyPair::KeyName"},
        "TemplateName": {"Type": "String"},
    },
    "Resources": {"Launch": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
        "LaunchTemplateName": {"Ref": "TemplateName"},
        "LaunchTemplateData": {"KeyName": {"Ref": "KeyName"}},
    }}},
    "Outputs": {"LaunchId": {"Value": {"Ref": "Launch"}}},
})


def _gone_ok(undo, code: str):
    """A cleanup running ``undo()`` that treats only ``code`` as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _poll_stack(cf, stack_id: str, done, budget_s: float = 300.0) -> str:
    """Read the stack every 2 s until its status is in ``done``; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _poll_stack(cf, stack_id, _ENDED)
    cf.delete_stack(StackName=stack_id)
    final = _poll_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _launch(ctx, cf, stack_name: str, key: str, template_name: str) -> tuple:
    """CreateStack with the key parameter; the delete is registered first. Return (id, status)."""
    made: dict = {}
    ctx.on_cleanup(lambda: made and _remove_stack(cf, made["id"]))
    made["id"] = cf.create_stack(
        StackName=stack_name, TemplateBody=_TEMPLATE,
        Parameters=[{"ParameterKey": "KeyName", "ParameterValue": key},
                    {"ParameterKey": "TemplateName", "ParameterValue": template_name}],
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    return made["id"], _poll_stack(cf, made["id"], _ENDED)


def _new_key(ec2, name: str) -> None:
    ec2.create_key_pair(
        KeyName=name, KeyType="ed25519",
        TagSpecifications=[{"ResourceType": "key-pair",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )


def _template_key(ec2, template_name: str) -> list:
    """The KeyName of each version of the named launch template."""
    versions = ec2.describe_launch_template_versions(LaunchTemplateName=template_name)
    return [v["LaunchTemplateData"].get("KeyName") for v in versions["LaunchTemplateVersions"]]


def _template_refusal(ec2, template_name: str) -> tuple:
    try:
        ec2.describe_launch_templates(LaunchTemplateNames=[template_name])
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the launch template exists, but its stack was refused")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::EC2::KeyPair::KeyName parameter naming no key in the Region stops the stack.

    The stack rolls back with no launch template created; once EC2 holds that key, the same
    CreateStack deploys a launch template carrying it.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-supplied-parameter-types.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")

    # Positive control: a key the check holds deploys and reaches the launch template.
    owned = ctx.unique_name("sim2real-xsvc-kp-own-")
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_key_pair(KeyName=owned), "InvalidKeyPair.NotFound"))
    _new_key(ec2, owned)
    control_lt = ctx.unique_name("sim2real-xsvc-lt-ok-")
    _, status = _launch(ctx, cf, ctx.unique_name("sim2real-xsvc-kpparam-ok-"), owned, control_lt)
    assert status == "CREATE_COMPLETE", f"a held key must deploy, got {status!r}"
    assert _template_key(ec2, control_lt) == [owned], "control launch template lacks the held key"

    # The one break: the parameter names a key no one created.
    missing = ctx.unique_name("sim2real-xsvc-kp-none-")
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_key_pair(KeyName=missing), "InvalidKeyPair.NotFound"))
    stack_name = ctx.unique_name("sim2real-xsvc-kpparam-")
    refused_lt = ctx.unique_name("sim2real-xsvc-lt-")
    stack_id, status = _launch(ctx, cf, stack_name, missing, refused_lt)
    assert status == "ROLLBACK_COMPLETE", f"a key no one holds must stop the stack, got {status!r}"
    resources = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    assert resources == [], f"the refused stack holds {len(resources)} resource(s)"
    got = _template_refusal(ec2, refused_lt)
    assert got == ("InvalidLaunchTemplateName.NotFoundException",
                   "At least one of the launch templates specified in the request does not exist."), got

    # Restore: once EC2 holds the key, the identical stack deploys with it.
    _remove_stack(cf, stack_id)
    _new_key(ec2, missing)
    stack_id, status = _launch(ctx, cf, stack_name, missing, refused_lt)
    assert status == "CREATE_COMPLETE", f"the now-held key must deploy, got {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    listed = ec2.describe_launch_templates(LaunchTemplateNames=[refused_lt])["LaunchTemplates"]
    assert [t["LaunchTemplateId"] for t in listed] == [outputs["LaunchId"]], (
        "the launch template EC2 lists is not the stack's Ref")
    assert _template_key(ec2, refused_lt) == [missing], "launch template lacks the now-held key"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
