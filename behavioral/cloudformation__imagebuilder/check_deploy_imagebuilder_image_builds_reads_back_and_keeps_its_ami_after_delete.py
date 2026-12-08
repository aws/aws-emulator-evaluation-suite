"""deploy-imagebuilder-image-builds-reads-back-and-keeps-its-ami-after-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-imagebuilder-image-builds-reads-back-and-keeps-its-ami-after-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; still answering at the end fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def masked(text, account, *names):
    """``text`` with the account and the run's names replaced by placeholders."""
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def expect_missing(fn, account, name, message):
    """Assert ``fn()`` raises ResourceNotFoundException whose masked message is ``message``."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message", ""), account, name))
        want = ("ResourceNotFoundException", message)
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected ResourceNotFoundException but the call succeeded: {result!r}")


# The template and the run

#: An AMI build launches an instance, runs the component and snapshots the volume.
_BUILD_DEADLINE_S = 2400.0
_BASE_DEADLINE_S = 600.0
_BUILD_TYPE = "t3.small"
_SEMVER = "1.0.0"
_COMPONENT_DOC = """name: sim2real-marker
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: WriteMarker
        action: ExecuteBash
        inputs:
          commands:
            - echo built-by-a-cloudformation-image > /var/tmp/sim2real-marker
"""


def _sub(text):
    return {"Fn::Sub": text}


def _template(name, with_image):
    """Network, build role, component, recipe, infrastructure and distribution; then the image."""
    log_group = f"/aws/imagebuilder/{name}"
    res = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.61.0.0/16", "EnableDnsSupport": True, "EnableDnsHostnames": True}},
        "Gateway": {"Type": "AWS::EC2::InternetGateway"},
        "GatewayAttach": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "InternetGatewayId": {"Ref": "Gateway"}}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.61.4.0/24", "MapPublicIpOnLaunch": True,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "Routes": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": {"Ref": "Vpc"}}},
        "DefaultRoute": {"Type": "AWS::EC2::Route", "DependsOn": "GatewayAttach", "Properties": {
            "RouteTableId": {"Ref": "Routes"}, "DestinationCidrBlock": "0.0.0.0/0",
            "GatewayId": {"Ref": "Gateway"}}},
        "SubnetRoutes": {"Type": "AWS::EC2::SubnetRouteTableAssociation", "Properties": {
            "SubnetId": {"Ref": "Subnet"}, "RouteTableId": {"Ref": "Routes"}}},
        # Egress only: the build instance is never reachable from outside.
        "BuildGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real image build, egress only", "VpcId": {"Ref": "Vpc"}}},
        "BuildLogs": {"Type": "AWS::Logs::LogGroup", "Properties": {
            "LogGroupName": log_group, "RetentionInDays": 1}},
        "BuildRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "ManagedPolicyArns": [
                _sub("arn:${AWS::Partition}:iam::aws:policy/AmazonSSMManagedInstanceCore")],
            "Policies": [{"PolicyName": "image-build", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": "imagebuilder:GetComponent",
                     "Resource": {"Ref": "Marker"}},
                    {"Effect": "Allow", "Action": "s3:GetObject",
                     "Resource": _sub("arn:${AWS::Partition}:s3:::ec2imagebuilder*")},
                    {"Effect": "Allow",
                     "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                     "Resource": _sub("arn:${AWS::Partition}:logs:${AWS::Region}:"
                                      "${AWS::AccountId}:log-group:" + log_group + ":*")},
                ]}}]}},
        "BuildProfile": {"Type": "AWS::IAM::InstanceProfile", "Properties": {
            "Roles": [{"Ref": "BuildRole"}]}},
        "Marker": {"Type": "AWS::ImageBuilder::Component", "Properties": {
            "Name": f"{name}-marker", "Version": _SEMVER, "Platform": "Linux",
            "Data": _COMPONENT_DOC}},
        "Recipe": {"Type": "AWS::ImageBuilder::ImageRecipe", "Properties": {
            "Name": name, "Version": _SEMVER,
            "ParentImage": _sub("arn:${AWS::Partition}:imagebuilder:${AWS::Region}:aws:"
                                "image/amazon-linux-2023-x86/x.x.x"),
            "Components": [{"ComponentArn": {"Ref": "Marker"}}]}},
        "Infra": {"Type": "AWS::ImageBuilder::InfrastructureConfiguration", "Properties": {
            "Name": f"{name}-infra", "InstanceProfileName": {"Ref": "BuildProfile"},
            "InstanceTypes": [_BUILD_TYPE], "SubnetId": {"Ref": "Subnet"},
            "SecurityGroupIds": [{"Ref": "BuildGroup"}], "TerminateInstanceOnFailure": True,
            "ResourceTags": {"sim2real": name}}},
        "Dist": {"Type": "AWS::ImageBuilder::DistributionConfiguration", "Properties": {
            "Name": f"{name}-dist", "Distributions": [{
                "Region": {"Ref": "AWS::Region"},
                "AmiDistributionConfiguration": {
                    "Name": f"{name}-{{{{ imagebuilder:buildDate }}}}",
                    "AmiTags": {"sim2real": name}}}]}},
    }
    outputs = {
        "RecipeArn": {"Value": {"Ref": "Recipe"}},
        "InfraArn": {"Value": {"Ref": "Infra"}},
        "DistArn": {"Value": {"Ref": "Dist"}},
    }
    if with_image:
        res["Image"] = {"Type": "AWS::ImageBuilder::Image", "DependsOn": "SubnetRoutes",
                        "Properties": {
                            "ImageRecipeArn": {"Ref": "Recipe"},
                            "InfrastructureConfigurationArn": {"Ref": "Infra"},
                            "DistributionConfigurationArn": {"Ref": "Dist"},
                            "ImageTestsConfiguration": {"ImageTestsEnabled": False},
                            "EnhancedImageMetadataEnabled": False,
                            "LoggingConfiguration": {"LogGroupName": {"Ref": "BuildLogs"}},
                            "Tags": {"sim2real-image": name}}}
        outputs.update({
            "ImageRef": {"Value": {"Ref": "Image"}},
            "ImageArn": {"Value": {"Fn::GetAtt": ["Image", "Arn"]}},
            "ImageName": {"Value": {"Fn::GetAtt": ["Image", "Name"]}},
            "ImageAmi": {"Value": {"Fn::GetAtt": ["Image", "ImageId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": outputs})


def _owned_amis(ec2, name):
    """Image ids of this account's AMIs carrying the distribution's sim2real=<name> tag."""
    return sorted(i["ImageId"] for i in paginate(
        ec2, "describe_images", "Images", Owners=["self"],
        Filters=[{"Name": "tag:sim2real", "Values": [name]}]))


def _drop_amis(ec2, name):
    """Deregister every AMI the build distributed, with its snapshots; the image delete keeps them."""
    for ami in _owned_amis(ec2, name):
        try:
            ec2.deregister_image(ImageId=ami, DeleteAssociatedSnapshots=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidAMIID.NotFound",
                                                     "InvalidAMIID.Unavailable"):
                raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Image builds an AMI that Image Builder and EC2 read back as templated.

    Dropping the Image from the stack removes it from Image Builder while its AMI stays available.
    """
    cf = ctx.client("cloudformation")
    ib = ctx.client("imagebuilder")
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-cfnib-img-")
    # Registered before the stack, so it runs after the stack's delete has removed the image.
    ctx.on_cleanup(lambda: _drop_amis(ec2, name))

    stack_id = create_stack(ctx, cf, name, _template(name, False), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_BASE_DEADLINE_S)
    assert status == "CREATE_COMPLETE", (
        f"base stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, True),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_BUILD_DEADLINE_S)
    assert status == "UPDATE_COMPLETE", (
        f"image-adding update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    version_arn = f"arn:{partition}:imagebuilder:{ctx.region}:{ctx.account}:image/{name}/{_SEMVER}"
    want_arn = f"{version_arn}/1"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Image")["StackResourceDetail"]["PhysicalResourceId"]
    assert (out["ImageRef"], out["ImageArn"], physical) == (want_arn,) * 3, (
        f"Ref {out['ImageRef']!r}, GetAtt Arn {out['ImageArn']!r}, physical id {physical!r}; "
        f"expected the first build of {name}/{_SEMVER}"
    )

    # The Ref against an independent list of the recipe version's builds.
    builds = until(lambda: [s["arn"] for s in paginate(
        ib, "list_image_build_versions", "imageSummaryList", imageVersionArn=version_arn)], bool)
    assert builds == [want_arn], f"ListImageBuildVersions {builds!r}, expected [{want_arn!r}]"

    image = ib.get_image(imageBuildVersionArn=want_arn)["image"]
    got = {
        "name": image.get("name"), "version": image.get("version"),
        "status": image.get("state", {}).get("status"), "platform": image.get("platform"),
        "recipe": image.get("imageRecipe", {}).get("arn"),
        "infra": image.get("infrastructureConfiguration", {}).get("arn"),
        "dist": image.get("distributionConfiguration", {}).get("arn"),
        "tests": image.get("imageTestsConfiguration", {}).get("imageTestsEnabled"),
        "enhanced": image.get("enhancedImageMetadataEnabled"),
        "logs": image.get("loggingConfiguration", {}).get("logGroupName"),
        "tag": image.get("tags", {}).get("sim2real-image"),
    }
    want = {
        "name": name, "version": f"{_SEMVER}/1", "status": "AVAILABLE", "platform": "Linux",
        "recipe": out["RecipeArn"], "infra": out["InfraArn"], "dist": out["DistArn"],
        "tests": False, "enhanced": False, "logs": f"/aws/imagebuilder/{name}", "tag": name,
    }
    assert got == want, f"GetImage reads {got!r}, expected {want!r}"
    assert out["ImageName"] == name, f"GetAtt Name {out['ImageName']!r}, expected {name!r}"

    # The output AMI is EC2's: GetAtt ImageId, the image's output and the distribution's tag agree.
    amis = [(a.get("region"), a.get("image")) for a in image.get("outputResources", {}).get(
        "amis", [])]
    assert amis == [(ctx.region, out["ImageAmi"])], (
        f"output AMIs {amis!r}, expected one in {ctx.region} equal to GetAtt ImageId"
    )
    tagged = until(lambda: _owned_amis(ec2, name), bool)
    assert tagged == [out["ImageAmi"]], f"AMIs tagged by the distribution {tagged!r}"
    ami = ec2.describe_images(ImageIds=[out["ImageAmi"]])["Images"][0]
    assert (ami["State"], ami["Name"].startswith(f"{name}-")) == ("available", True), (
        f"AMI state {ami['State']!r}, name {ami['Name']!r}; expected available, named {name}-*"
    )
    # The build's execution log lands in the configured group and carries the component's step.
    group = f"/aws/imagebuilder/{name}"
    streams = sorted(s["logStreamName"] for s in paginate(
        logs, "describe_log_streams", "logStreams", logGroupName=group))
    assert streams and all(isinstance(s, str) and s for s in streams), (
        f"log streams in the configured group: {streams!r}"
    )
    marked = paginate(logs, "filter_log_events", "events", logGroupName=group,
                      filterPattern='"WriteMarker"')
    assert any("WriteMarker" in e.get("message", "") and e.get("logStreamName") in streams
               for e in marked), (
        f"no event in {streams!r} names the component step WriteMarker; "
        f"{len(marked)} matched: {[e.get('message', '')[:160] for e in marked[:3]]!r}"
    )

    # Child before parent: the update drops only the Image; the recipe still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, False),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_BASE_DEADLINE_S)
    assert status == "UPDATE_COMPLETE", f"image-removing update ended {status!r}"
    until_raises(lambda: ib.get_image(imageBuildVersionArn=want_arn))
    arn_base = f"arn:{partition}:imagebuilder:{ctx.region}:<account>"
    expect_missing(lambda: ib.get_image(imageBuildVersionArn=want_arn), ctx.account, name,
                   "The following required resource 'Image' cannot be found: "
                   f"'{arn_base}:image/<name>/{_SEMVER}/1'.")
    recipe = ib.get_image_recipe(imageRecipeArn=out["RecipeArn"])["imageRecipe"]
    assert recipe.get("arn") == out["RecipeArn"], f"recipe after the image's delete {recipe!r}"
    kept = ec2.describe_images(ImageIds=[out["ImageAmi"]])["Images"]
    assert [i["State"] for i in kept] == ["available"], (
        f"the deleted image's AMI reads {[i['State'] for i in kept]!r}, expected it kept available"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: ib.get_image_recipe(imageRecipeArn=out["RecipeArn"]))
    expect_missing(lambda: ib.get_image_recipe(imageRecipeArn=out["RecipeArn"]), ctx.account,
                   name, "The following required resource 'ImageRecipe' cannot be found: "
                   f"'{arn_base}:image-recipe/<name>/{_SEMVER}'.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
