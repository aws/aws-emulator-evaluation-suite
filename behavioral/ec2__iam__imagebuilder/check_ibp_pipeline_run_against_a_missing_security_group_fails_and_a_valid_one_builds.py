"""ibp-pipeline-run-against-a-missing-security-group-fails-and-a-valid-one-builds."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-pipeline-run-against-a-missing-security-group-fails-and-a-valid-one-builds"
GROUP = "pipeline-execution"
SERVICES = ['ec2', 'iam', 'imagebuilder']


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A pipeline naming a nonexistent security group is created clean but its first build ends
    FAILED and lastRunStatus settles on FAILED; the same pipeline over the real group starts
    BUILDING and cancels to CANCELLED.
    """
    ib = ctx.client("imagebuilder")
    net = _network(ctx)
    profile = _profile(ctx)
    recipe = _recipe(ctx, _component(ctx))
    bad = _pipeline(ctx, recipe, _infra(ctx, profile, net,
                                        securityGroupIds=["sg-0123456789abcdef0"]))
    good = _pipeline(ctx, recipe, _infra(ctx, profile, net))
    bad_img = _start(ctx, bad)
    state = _poll(lambda: _image_state(ctx, bad_img), lambda s: s["status"] in _TERMINAL,
                  timeout_s=600.0, interval_s=5.0, description="bad-SG image terminal")
    assert state["status"] == "FAILED", f"the missing-SG build ended {state!r}, not FAILED"
    last = _poll(lambda: ib.get_image_pipeline(imagePipelineArn=bad)["imagePipeline"].get(
        "lastRunStatus"), lambda s: s == "FAILED", timeout_s=180.0, interval_s=5.0,
        description="bad pipeline lastRunStatus FAILED")
    assert last == "FAILED", f"bad pipeline lastRunStatus {last!r}"
    # Positive control: the same recipe over the real group launches. BUILDING lasts minutes
    # (instance launch, SSM registration, build), so polling into it is not sampling luck.
    good_img = _start(ctx, good)
    state = _poll(lambda: _image_state(ctx, good_img),
                  lambda s: s["status"] in ("BUILDING",) + _TERMINAL,
                  timeout_s=300.0, interval_s=5.0, description="good image BUILDING")
    assert state["status"] == "BUILDING", f"the valid pipeline's build is {state!r}"
    ib.cancel_image_creation(imageBuildVersionArn=good_img)
    state = _poll(lambda: _image_state(ctx, good_img), lambda s: s["status"] in _TERMINAL,
                  timeout_s=600.0, interval_s=10.0, description="cancelled image terminal")
    assert state["status"] == "CANCELLED", f"the cancelled build ended {state!r}"

#: A minimal valid component document.
_DOC = (
    "name: install-awscli-v2\n"
    "description: Installs AWS CLI version 2 on Amazon Linux 2\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: InstallAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo install\n"
    "  - name: validate\n"
    "    steps:\n"
    "      - name: ValidateAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo validate\n"
)


def _parent(ctx) -> str:
    return f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/x.x.x"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); return the result, raise AssertionError at deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine, anything else is printed as a leak."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise RuntimeError(f"{exc}") from exc


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              tags={"sim2real:managed": "true"}, **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    return arn


def _recipe(ctx, component_arn, name=None, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    arn = ib.create_image_recipe(name=name, semanticVersion=version, parentImage=_parent(ctx),
                                 components=[{"componentArn": component_arn}],
                                 tags={"sim2real:managed": "true"}, **kw)["imageRecipeArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_image_recipe(imageRecipeArn=arn)))
    return arn


def _network(ctx) -> dict:
    """A private VPC + subnet + security group. Teardown first waits for the VPC to hold no ENI:
    a terminated build instance keeps its ENI a while, and delete_subnet fails until then."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.81.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet_ec2(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.81.1.0/24",
                               AvailabilityZone=az, TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet_ec2(lambda: ec2.delete_subnet(SubnetId=subnet)))
    sg = ec2.create_security_group(VpcId=vpc, GroupName=ctx.unique_name("sim2real-ibp-"),
                                   Description="image builder build",
                                   TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real:managed", "Value": "true"}]}])["GroupId"]
    ctx.on_cleanup(lambda: _quiet_ec2(lambda: ec2.delete_security_group(GroupId=sg)))
    ctx.on_cleanup(lambda: _drain_vpc(ctx, vpc))
    return {"vpc": vpc, "subnet": subnet, "sg": sg}


def _drain_vpc(ctx, vpc: str) -> None:
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 420.0
    while True:
        live = [i["InstanceId"] for r in ec2.describe_instances(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Reservations"]
            for i in r["Instances"] if i["State"]["Name"] != "terminated"]
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]
        if not live and not enis:
            return
        if live:
            # The VPC is this check's own private one, so any live instance in it is a build
            # instance this check started; a cancel does not always reap it (measured).
            _quiet_ec2(lambda: ec2.terminate_instances(InstanceIds=live))
        if time.monotonic() >= deadline:
            raise RuntimeError(f"VPC {vpc} still holds {live!r} and {len(enis)} ENIs")
        time.sleep(10.0)


def _quiet_ec2(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{exc}") from exc


_POLICIES = ("EC2InstanceProfileForImageBuilder", "AmazonSSMManagedInstanceCore")


def _profile(ctx, *, with_role=True) -> str:
    """An EC2-trusting role with the Image Builder managed policies, in an instance profile of
    the same name. With with_role=False the profile is created EMPTY."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ibp-")
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    for pol in _POLICIES:
        ctx.on_cleanup(lambda p=pol: _quiet(lambda: iam.detach_role_policy(
            RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{p}")))
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{pol}")
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    iam.create_instance_profile(InstanceProfileName=name)
    if with_role:
        _add_role(ctx, name)
    return name


def _add_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    ctx.on_cleanup(lambda: _quiet(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name)))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)


def _infra(ctx, profile: str, net: dict, name=None, **kw) -> str:
    """create_infrastructure_configuration, retrying only the fresh-profile visibility transient:
    a just-created profile is refused "The provided instance profile does not exist" for ~11 s."""
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    args = dict(name=name, instanceTypes=["t3.medium"], instanceProfileName=profile,
                subnetId=net["subnet"], securityGroupIds=[net["sg"]],
                terminateInstanceOnFailure=True, tags={"sim2real:managed": "true"})
    args.update(kw)
    deadline = time.monotonic() + 180.0
    while True:
        try:
            arn = ib.create_infrastructure_configuration(**args)["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "instance profile does not exist" not in msg or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_infrastructure_configuration(
        infrastructureConfigurationArn=arn)))
    return arn


def _pipeline(ctx, recipe: str, infra: str, dist=None, name=None, **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    args = dict(name=name, imageRecipeArn=recipe, infrastructureConfigurationArn=infra,
                imageTestsConfiguration={"imageTestsEnabled": False}, status="ENABLED",
                tags={"sim2real:managed": "true"})
    if dist:
        args["distributionConfigurationArn"] = dist
    args.update(kw)
    # Registered before the create, so it pops after the pipeline delete below.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/imagebuilder/pipeline/{name}"))
    arn = ib.create_image_pipeline(**args)["imagePipelineArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_image_pipeline(imagePipelineArn=arn)))
    return arn


def _start(ctx, pipeline: str) -> str:
    """Start one execution and register its teardown: cancel if still running, then delete, then
    reap the image's own log group (registered first, so it runs after the image is gone)."""
    ib = ctx.client("imagebuilder")
    recipe = ib.get_image_recipe(imageRecipeArn=ib.get_image_pipeline(
        imagePipelineArn=pipeline)["imagePipeline"]["imageRecipeArn"])["imageRecipe"]["name"]
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/imagebuilder/{recipe}", settle_s=30.0))
    arn = ib.start_image_pipeline_execution(imagePipelineArn=pipeline)["imageBuildVersionArn"]

    def _undo() -> None:
        try:
            ib.cancel_image_creation(imageBuildVersionArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        # Measured: in a subnet with no route to SSM, a CANCELLED build's instance was still
        # `running` 15 minutes later — the cancel does not reap it. Terminate it by its tag.
        _terminate_build_instances(ctx, arn)
        deadline = time.monotonic() + 300.0
        while True:
            try:
                ib.delete_image(imageBuildVersionArn=arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ResourceDependencyException" or time.monotonic() >= deadline:
                    raise RuntimeError(f"image {arn}: {exc}") from exc
            time.sleep(10.0)

    ctx.on_cleanup(_undo)
    return arn



def _reap_log_group(ctx, group: str, *, settle_s: float = 60.0) -> None:
    """Delete a log group Image Builder creates for this check's build, by exact name. Neither
    group goes away with the image or pipeline, and the pipeline's can appear after the build is
    terminal, so the delete repeats over a bounded settle window."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + settle_s
    while True:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise RuntimeError(f"log group {group}: {exc}") from exc
        if time.monotonic() >= deadline:
            return
        time.sleep(10.0)


def _terminate_build_instances(ctx, image_arn: str) -> None:
    ec2 = ctx.client("ec2")
    ids = [i["InstanceId"] for r in ec2.describe_instances(Filters=[
        {"Name": "tag:Ec2ImageBuilderArn", "Values": [image_arn]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
    ])["Reservations"] for i in r["Instances"]]
    if ids:
        _quiet_ec2(lambda: ec2.terminate_instances(InstanceIds=ids))


_TERMINAL = ("AVAILABLE", "FAILED", "CANCELLED")


def _image_state(ctx, arn: str) -> dict:
    return ctx.client("imagebuilder").get_image(imageBuildVersionArn=arn)["image"]["state"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
