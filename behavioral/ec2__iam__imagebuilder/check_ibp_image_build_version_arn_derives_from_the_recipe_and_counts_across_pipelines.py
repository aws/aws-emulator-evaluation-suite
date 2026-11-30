"""ibp-image-build-version-arn-derives-from-the-recipe-and-counts-across-pipelines."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-image-build-version-arn-derives-from-the-recipe-and-counts-across-pipelines"
GROUP = "pipeline-execution"
SERVICES = ['ec2', 'iam', 'imagebuilder']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An execution's image build version ARN is named for the RECIPE, not the pipeline, and its
    build number counts across every pipeline sharing that recipe: two pipelines started in turn
    yield builds 1 and 2, each then lists only its own image with dateLastRun set.
    """
    ib = ctx.client("imagebuilder")
    net = _network(ctx)
    profile = _profile(ctx)
    rname = ctx.unique_name("sim2real-ibp-")
    recipe = _recipe(ctx, _component(ctx), name=rname)
    infra = _infra(ctx, profile, net, securityGroupIds=["sg-0123456789abcdef0"])
    p1, p2 = _pipeline(ctx, recipe, infra), _pipeline(ctx, recipe, infra)
    i1 = _start(ctx, p1)
    i2 = _start(ctx, p2)
    base = recipe.replace(":image-recipe/", ":image/")
    assert (i1, i2) == (f"{base}/1", f"{base}/2"), (
        f"build ARNs {(i1, i2)!r}, expected {(base + '/1', base + '/2')!r}")
    for pipe, img in ((p1, i1), (p2, i2)):
        listed = _poll(lambda p=pipe: ib.list_image_pipeline_images(
            imagePipelineArn=p)["imageSummaryList"], lambda v: len(v) > 0, timeout_s=120.0,
            interval_s=5.0, description=f"{pipe} lists its image")
        assert [s["arn"] for s in listed] == [img], (
            f"{pipe} lists {[s['arn'] for s in listed]!r}, expected only {img!r}")
        # Measured: dateLastRun can lag the image's appearance in the pipeline's listing (one
        # replay read it unset right after the listing showed the build), so it is polled, bounded.
        got = _poll(lambda p=pipe: ib.get_image_pipeline(imagePipelineArn=p)["imagePipeline"],
                    lambda d: bool(d.get("dateLastRun")), timeout_s=120.0, interval_s=5.0,
                    description=f"{pipe} reports dateLastRun")
        assert got.get("dateLastRun"), f"dateLastRun not set after a start: {got!r}"
    for img in (i1, i2):
        state = _poll(lambda a=img: _image_state(ctx, a), lambda s: s["status"] in _TERMINAL,
                      timeout_s=600.0, interval_s=5.0, description=f"{img} terminal")
        assert state["status"] == "FAILED", f"{img} ended {state!r}"

#: A minimal valid component document, shaped like the task's install-awscli-v2 component.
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
    """A teardown step: an already-absent resource is fine, anything else raises."""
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
    """A private VPC + subnet + security group standing in for the task's default VPC lookup.

    Teardown waits for the VPC to hold no ENI first: a build instance Image Builder launched and
    terminated keeps its ENI for a while, and delete_subnet fails DependencyViolation until then.
    """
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
        if not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist")):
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
    """create_infrastructure_configuration with the fresh-profile visibility transient retried.

    Measured: a profile created seconds earlier is refused InvalidParameterValueException "The
    provided instance profile does not exist" for ~11 s (three rounds). The retry is scoped to that
    one message so any other InvalidParameterValueException is not swallowed.
    """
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
            code = err.response["Error"]["Code"]
            msg = err.response["Error"].get("Message", "")
            # Measured: both builds here run against a missing security group and reach FAILED
            # before teardown, which CancelImageCreation refuses with this message, not not-found.
            if code != "ResourceNotFoundException" and (
                code != "InvalidParameterValueException" or "terminal state" not in msg
            ):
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
    """Delete one log group Image Builder itself creates for this check's build, by exact name.

    Measured: a build writes /aws/imagebuilder/<image name> (the image takes the recipe's name) and
    /aws/imagebuilder/pipeline/<pipeline name>; neither goes away with the image or the pipeline,
    and the pipeline's group can first appear after its build is terminal. So the delete repeats
    over a bounded settle window, and the name carries this check's unique token.
    """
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
