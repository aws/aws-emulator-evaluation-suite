"""create-stack-type-not-offered-in-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-type-not-offered-in-region-rejected"
GROUP = "template_validation"
SERVICES = ["cloudformation"]

# Region-pinned: AWS::Personalize::DatasetGroup is offered in us-east-1 but not in us-west-1,
# a default-enabled commercial Region (AWS Regional services list for CloudFormation types).
ABSENT_REGION = "us-west-1"
OFFERED_REGION = "us-east-1"
REGIONAL_TYPE = "AWS::Personalize::DatasetGroup"
EVERYWHERE_TYPE = "AWS::CloudFormation::WaitConditionHandle"
REFUSAL = ("ValidationError", f"Template format error: Unrecognized resource types: [{REGIONAL_TYPE}]")
NOT_FOUND = re.compile(r"Stack with id (\S+) does not exist")


@tags("axis:rejection", "cap:c3", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Region that does not offer a resource type refuses CreateStack and ValidateTemplate naming it,
    leaves no stack, and still validates the same template with an offered type; a Region that
    offers the type validates the identical template.

    Reference: https://repost.aws/knowledge-center/cloudformation-template-validation
    """
    absent = ctx.client("cloudformation", region=ABSENT_REGION)
    offered = ctx.client("cloudformation", region=OFFERED_REGION)
    group_name = ctx.unique_name("sim2real-cfn-regtype-")
    regional_body = _template(REGIONAL_TYPE, {"Name": group_name})
    neighbour_body = _template(EVERYWHERE_TYPE, None)

    # Positive control in the absent Region: the template differing only in its Type validates.
    neighbour = absent.validate_template(TemplateBody=neighbour_body)
    assert neighbour.get("Parameters") == [], (
        f"ValidateTemplate in {ABSENT_REGION} must accept the {EVERYWHERE_TYPE} template with no "
        f"parameters, got {neighbour!r}"
    )

    # Control in a Region that offers the type: the identical template validates.
    validated = offered.validate_template(TemplateBody=regional_body)
    assert validated.get("Parameters") == [], (
        f"ValidateTemplate in {OFFERED_REGION} must accept the {REGIONAL_TYPE} template with no "
        f"parameters, got {validated!r}"
    )

    stack_name = ctx.unique_name("sim2real-cfn-regtype-")
    got = _error(
        lambda: absent.create_stack(
            StackName=stack_name,
            TemplateBody=regional_body,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        on_success=lambda: ctx.on_cleanup(
            _teardown(lambda: _delete_stack(absent, stack_name, ctx.time_left()), "ValidationError")
        ),
    )
    assert got == REFUSAL, (
        f"CreateStack in {ABSENT_REGION} with {REGIONAL_TYPE} must be refused as {REFUSAL!r}, "
        f"got {got!r}"
    )

    checked = _error(lambda: absent.validate_template(TemplateBody=regional_body))
    assert checked == REFUSAL, (
        f"ValidateTemplate in {ABSENT_REGION} with {REGIONAL_TYPE} must be refused as {REFUSAL!r}, "
        f"got {checked!r}"
    )

    # The refusal is up front: no stack by that name, not even a rolled-back one.
    code, message = _error(lambda: absent.describe_stacks(StackName=stack_name))
    found = NOT_FOUND.fullmatch(message)
    assert code == "ValidationError" and found, (
        f"no stack may exist after the refused CreateStack, DescribeStacks answered "
        f"{(code, message)!r}"
    )
    assert found.group(1) == stack_name, (
        f"the not-found answer must name the stack asked for, got {message!r}"
    )
    listed = {
        s["StackName"]
        for page in absent.get_paginator("list_stacks").paginate()
        for s in page["StackSummaries"]
    }
    assert stack_name not in listed, (
        f"ListStacks in {ABSENT_REGION} lists the refused stack name, so it was created and failed"
    )


def _template(resource_type: str, properties: dict | None) -> str:
    """A one-resource template; the two bodies differ only in the resource's Type and Properties."""
    resource: dict = {"Type": resource_type}
    if properties is not None:
        resource["Properties"] = properties
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Item": resource}})


def _error(call, on_success=None) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    if on_success is not None:
        on_success()
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on a stack's own not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] in not_found and err.get("Message", "").endswith("does not exist"):
                return
            raise

    return run_undo


def _delete_stack(cf, name: str, budget_s: float) -> None:
    """Delete a stack and poll until it reads DELETE_COMPLETE or no longer resolves by name."""
    cf.delete_stack(StackName=name)
    deadline = time.monotonic() + max(30.0, budget_s - 10.0)
    while True:
        status = cf.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack {name!r} ended its delete as {status!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
