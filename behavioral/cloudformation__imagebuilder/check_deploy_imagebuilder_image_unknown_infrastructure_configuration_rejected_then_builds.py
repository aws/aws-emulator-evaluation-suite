"""deploy-imagebuilder-image-unknown-infrastructure-configuration-rejected-then-builds."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-imagebuilder-image-unknown-infrastructure-configuration-rejected-then-builds"
GROUP = "deploy"
SERVICES = ["cloudformation", "imagebuilder"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise, naming each failed resource, unless gone."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` and return it; unsettled at the end fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a stack never accepted needs no delete."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``; on success ``undo(result)`` runs first."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# The template and the run

#: Building the AMI launches an instance, runs one component and snapshots the root volume.
_BUILD_DEADLINE_S = 2400.0
_SETUP_DEADLINE_S = 600.0
_VERSION = "2.1.0"
_STEP_DOC = """name: sim2real-touch
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: TouchFile
        action: ExecuteBash
        inputs:
          commands:
            - touch /var/tmp/sim2real-built
"""


def _stack_body(name, image_infra=None):
    """Build prerequisites, plus an Image that uses ``image_infra`` as its infrastructure ARN."""
    group = f"/aws/imagebuilder/{name}"
    part = "arn:${AWS::Partition}"
    body = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.62.0.0/16"}},
        "Igw": {"Type": "AWS::EC2::InternetGateway"},
        "IgwLink": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {
            "VpcId": {"Ref": "Net"}, "InternetGatewayId": {"Ref": "Igw"}}},
        "Public": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.62.8.0/24", "MapPublicIpOnLaunch": True,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "Table": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Net"}}},
        "Egress": {"Type": "AWS::EC2::Route", "DependsOn": "IgwLink", "Properties": {
            "RouteTableId": {"Ref": "Table"}, "DestinationCidrBlock": "0.0.0.0/0",
            "GatewayId": {"Ref": "Igw"}}},
        "TableLink": {"Type": "AWS::EC2::SubnetRouteTableAssociation", "Properties": {
            "SubnetId": {"Ref": "Public"}, "RouteTableId": {"Ref": "Table"}}},
        # No ingress rule: nothing outside reaches the build instance.
        "NoIngress": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real build instance without ingress",
            "VpcId": {"Ref": "Net"}}},
        "Logs": {"Type": "AWS::Logs::LogGroup", "Properties": {
            "LogGroupName": group, "RetentionInDays": 1}},
        "Builder": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "ManagedPolicyArns": [
                {"Fn::Sub": f"{part}:iam::aws:policy/AmazonSSMManagedInstanceCore"}],
            "Policies": [{"PolicyName": "build-access", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": "imagebuilder:GetComponent",
                     "Resource": {"Ref": "Step"}},
                    {"Effect": "Allow", "Action": "s3:GetObject",
                     "Resource": {"Fn::Sub": f"{part}:s3:::ec2imagebuilder*"}},
                    {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                     "Resource": {"Fn::Sub": f"{part}:logs:${{AWS::Region}}:${{AWS::AccountId}}"
                                             f":log-group:{group}:*"}},
                ]}}]}},
        "Profile": {"Type": "AWS::IAM::InstanceProfile", "Properties": {
            "Roles": [{"Ref": "Builder"}]}},
        "Step": {"Type": "AWS::ImageBuilder::Component", "Properties": {
            "Name": f"{name}-step", "Version": _VERSION, "Platform": "Linux",
            "Data": _STEP_DOC}},
        "Recipe": {"Type": "AWS::ImageBuilder::ImageRecipe", "Properties": {
            "Name": name, "Version": _VERSION,
            "ParentImage": {"Fn::Sub": f"{part}:imagebuilder:${{AWS::Region}}:aws:image/"
                                       "amazon-linux-2023-x86/x.x.x"},
            "Components": [{"ComponentArn": {"Ref": "Step"}}]}},
        "Infra": {"Type": "AWS::ImageBuilder::InfrastructureConfiguration", "Properties": {
            "Name": f"{name}-infra", "InstanceProfileName": {"Ref": "Profile"},
            "InstanceTypes": ["t3.small"], "SubnetId": {"Ref": "Public"},
            "SecurityGroupIds": [{"Ref": "NoIngress"}], "TerminateInstanceOnFailure": True,
            "ResourceTags": {"sim2real": name}}},
        "Dist": {"Type": "AWS::ImageBuilder::DistributionConfiguration", "Properties": {
            "Name": f"{name}-dist", "Distributions": [{
                "Region": {"Ref": "AWS::Region"},
                "AmiDistributionConfiguration": {
                    "Name": f"{name}-{{{{ imagebuilder:buildDate }}}}",
                    "AmiTags": {"sim2real": name}}}]}},
    }
    outputs = {"InfraArn": {"Value": {"Ref": "Infra"}}, "RecipeArn": {"Value": {"Ref": "Recipe"}}}
    if image_infra is not None:
        body["Image"] = {"Type": "AWS::ImageBuilder::Image", "DependsOn": "TableLink",
                         "Properties": {
                             "ImageRecipeArn": {"Ref": "Recipe"},
                             "InfrastructureConfigurationArn": image_infra,
                             "DistributionConfigurationArn": {"Ref": "Dist"},
                             "ImageTestsConfiguration": {"ImageTestsEnabled": False},
                             "EnhancedImageMetadataEnabled": False}}
        outputs["ImageArn"] = {"Value": {"Fn::GetAtt": ["Image", "Arn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": body,
                       "Outputs": outputs})


def _built_amis(ec2, name):
    return [i["ImageId"] for i in paginate(
        ec2, "describe_images", "Images", Owners=["self"],
        Filters=[{"Name": "tag:sim2real", "Values": [name]}])]


def _deregister_built(ec2, name):
    """Deregister the AMIs the distribution tagged, snapshots included; a failed call raises."""
    for ami in _built_amis(ec2, name):
        try:
            ec2.deregister_image(ImageId=ami, DeleteAssociatedSnapshots=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
                raise


def _images_named(ib, name):
    return paginate(ib, "list_images", "imageVersionList", owner="Self",
                    filters=[{"name": "name", "values": [name]}])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Image naming an infrastructure configuration that does not exist is refused.

    No image exists after the rollback, and the same Image naming the stack's own one builds.
    """
    cf = ctx.client("cloudformation")
    ib = ctx.client("imagebuilder")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-cfnib-neg-")
    absent = f"{name}-absent"
    # Registered before the stack, so it runs once the stack's delete has removed the image.
    ctx.on_cleanup(lambda: _deregister_built(ec2, name))

    stack_id = create_stack(ctx, cf, name, _stack_body(name), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_SETUP_DEADLINE_S)
    assert status == "CREATE_COMPLETE", (
        f"prerequisite stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    infra_arn = stack_outputs(cf, stack_id)["InfraArn"]
    read = ib.get_infrastructure_configuration(infrastructureConfigurationArn=infra_arn)
    assert read["infrastructureConfiguration"]["arn"] == infra_arn, f"infra reads {read!r}"

    bogus = {"Fn::Sub": "arn:${AWS::Partition}:imagebuilder:${AWS::Region}:${AWS::AccountId}:"
                        f"infrastructure-configuration/{absent}"}
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(name, bogus),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_SETUP_DEADLINE_S)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"refused update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    partition = stack_id.split(":")[1]
    missing = (f"arn:{partition}:imagebuilder:{ctx.region}:<account>:"
               "infrastructure-configuration/<name>")
    want = ("Your request is invalid. The Image could not be created because the Infrastructure "
            f"Configuration '{missing}' does not exist.Please update the resource ARN and try "
            "again.. Verify your request and try again. (Service: Imagebuilder, Status Code: 400, "
            "Request ID: <id>) (SDK Attempt Count: <n>)", "InvalidRequest")
    got = handler_reason(failed_reason(stack_events(cf, stack_id), "Image"), ctx.account, absent)
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    listed = _images_named(ib, name)
    assert listed == [], f"the refused image is listed: {listed!r}"

    # The identical Image, its infrastructure reference made the stack's own, builds.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(name, {"Ref": "Infra"}),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_BUILD_DEADLINE_S)
    assert status == "UPDATE_COMPLETE", (
        f"restored update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    want_version = f"arn:{partition}:imagebuilder:{ctx.region}:{ctx.account}:image/{name}/{_VERSION}"
    image_arn = stack_outputs(cf, stack_id)["ImageArn"]
    assert image_arn == f"{want_version}/1", (
        f"GetAtt Arn {image_arn!r}, expected the first build of {name}/{_VERSION}"
    )
    image = ib.get_image(imageBuildVersionArn=image_arn)["image"]
    got = (image["state"]["status"], image.get("infrastructureConfiguration", {}).get("arn"))
    assert got == ("AVAILABLE", infra_arn), f"restored image reads {got!r}"
    listed = until(lambda: [i["arn"] for i in _images_named(ib, name)], bool)
    assert listed == [want_version], f"ListImages {listed!r}, expected [{want_version!r}]"
    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
