"""iac-generator-unregistered-type-rejected-while-cloudcontrol-stack-is-modelled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iac-generator-unregistered-type-rejected-while-cloudcontrol-stack-is-modelled"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation"]

_TYPE = "AWS::CloudFormation::Stack"
_UNREGISTERED = "AWS::Nope::Thing"
_INNER = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Pin": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}


def _refusal(call) -> tuple:
    """(code, message) of the ClientError call() raises; an answer instead raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, it answered {answer!r}")


def _finish(cc, token: str, budget_s: float = 300.0) -> dict:
    """The resource request's progress event once it is no longer pending or in progress."""
    limit = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"resource request stayed {event['OperationStatus']!r} for {budget_s}s")
        time.sleep(2)


def _generated(cfn, name: str, budget_s: float = 240.0) -> dict:
    """DescribeGeneratedTemplate once the template is COMPLETE or FAILED."""
    limit = time.monotonic() + budget_s
    while True:
        answer = cfn.describe_generated_template(GeneratedTemplateName=name)
        if answer["Status"] in ("COMPLETE", "FAILED"):
            return answer
        if time.monotonic() > limit:
            raise AssertionError(f"generated template stayed {answer['Status']!r} for {budget_s}s")
        time.sleep(2)


def _not_found(cfn, name: str) -> None:
    """Assert DescribeGeneratedTemplate refuses ``name`` as a template that does not exist."""
    code, message = _refusal(lambda: cfn.describe_generated_template(GeneratedTemplateName=name))
    head = (f"Template with arn {name} does not exist (Service: CfnTemplateGenerationServiceLambda; "
            "Status Code: 400; Error Code: GeneratedTemplateNotFoundException; Request ID: ")
    assert code == "GeneratedTemplateNotFound" and message.startswith(head) and message.endswith(
        "; Proxy: null)"), f"template {name} should not exist, DescribeGeneratedTemplate answered {(code, message)!r}"


def _gone(cfn, name: str, budget_s: float = 120.0) -> None:
    """Wait until DescribeGeneratedTemplate no longer finds ``name``, then assert its refusal."""
    limit = time.monotonic() + budget_s
    while True:
        try:
            status = cfn.describe_generated_template(GeneratedTemplateName=name)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "GeneratedTemplateNotFound":
                break
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"generated template {name} stayed {status!r} for {budget_s}s")
        time.sleep(2)
    _not_found(cfn, name)


def _drop_template(cfn, name: str) -> None:
    try:
        cfn.delete_generated_template(GeneratedTemplateName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "GeneratedTemplateNotFound":
            return
        raise


def _drop_stack(cc, cfn, name: str) -> None:
    """Delete the stack named ``name`` through Cloud Control if CloudFormation holds it live."""
    try:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    event = _finish(cc, cc.delete_resource(TypeName=_TYPE, Identifier=stack["StackId"])[
        "ProgressEvent"]["RequestToken"])
    if event["OperationStatus"] != "SUCCESS":
        raise AssertionError(f"stack delete ended {event!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """The IaC generator refuses a template naming a type the registry does not hold and creates no
    template, while the same request without it models the Cloud Control-created stack with the
    properties Cloud Control reads for it.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-xsvc-cciac-")
    ctx.on_cleanup(lambda n=name: _drop_stack(cc, cfn, n))
    tags_in = [{"Key": "sim2real", "Value": CHECK}]
    made = _finish(cc, cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(
        {"StackName": name, "TemplateBody": json.dumps(_INNER), "Tags": tags_in}))["ProgressEvent"]["RequestToken"])
    assert made["OperationStatus"] == "SUCCESS", f"the stack create should succeed, got {made!r}"
    stack_id = made["Identifier"]
    assert stack_id == cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"], (
        "Cloud Control's identifier is not the stack's StackId")
    model = json.loads(cc.get_resource(TypeName=_TYPE, Identifier=stack_id)["ResourceDescription"]["Properties"])

    # Neither service knows the unregistered type.
    unknown = _refusal(lambda: cc.get_resource(TypeName=_UNREGISTERED, Identifier=name))
    assert unknown == ("TypeNotFoundException", f"The type '{_UNREGISTERED}' cannot be found."), (
        f"Cloud Control answered {unknown!r} for the type")
    stack_entry = {"ResourceType": _TYPE, "ResourceIdentifier": {"StackId": stack_id}}
    bogus_entry = {"ResourceType": _UNREGISTERED, "ResourceIdentifier": {"Id": name}}
    refused_name = f"{name}-mixed"
    ctx.on_cleanup(lambda n=refused_name: _drop_template(cfn, n))
    got = _refusal(lambda: cfn.create_generated_template(
        GeneratedTemplateName=refused_name, Resources=[stack_entry, bogus_entry]))
    want = ("ValidationError", f"Resource type {_UNREGISTERED} is not supported yet")
    assert got == want, f"the template naming {_UNREGISTERED} should be refused as {want!r}, got {got!r}"
    _not_found(cfn, refused_name)

    # Positive control: the supported stack alone is modelled from what Cloud Control reads.
    good_name = f"{name}-stack"
    ctx.on_cleanup(lambda n=good_name: _drop_template(cfn, n))
    cfn.create_generated_template(GeneratedTemplateName=good_name, Resources=[stack_entry])
    done = _generated(cfn, good_name)
    rows = [(r["ResourceType"], r["ResourceIdentifier"], r.get("ResourceStatus")) for r in done["Resources"]]
    assert (done["Status"], rows) == ("COMPLETE", [(_TYPE, {"StackId": stack_id}, "COMPLETE")]), (
        f"the generated template ended {done['Status']!r} with {rows!r}")
    body = json.loads(cfn.get_generated_template(GeneratedTemplateName=good_name, Format="JSON")["TemplateBody"])
    modelled = [r for r in body.get("Resources", {}).values() if r.get("Type") == _TYPE]
    assert len(modelled) == 1, f"the template should model the one stack, got {body.get('Resources')!r}"
    props = modelled[0]["Properties"]
    for key in ("StackName", "TemplateBody", "Tags", "DisableRollback", "EnableTerminationProtection"):
        assert props.get(key) == model.get(key), (
            f"{key} is {props.get(key)!r} in the generated template, {model.get(key)!r} in Cloud Control")
    assert (props["StackName"], props["TemplateBody"], props["Tags"]) == (name, _INNER, tags_in), (
        f"the generated template models the stack as {props!r}")

    cfn.delete_generated_template(GeneratedTemplateName=good_name)
    _gone(cfn, good_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
