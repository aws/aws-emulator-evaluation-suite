"""ibp-delete-resources-referenced-by-a-pipeline-rejected."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-delete-resources-referenced-by-a-pipeline-rejected"
GROUP = "pipeline-references"
SERVICES = ['ec2', 'iam', 'imagebuilder']


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a pipeline references them, deleting its infrastructure configuration, distribution
    configuration or image recipe is each rejected ResourceDependencyException and each still
    resolves; after the pipeline is deleted all three deletes succeed.
    """
    ib = ctx.client("imagebuilder")
    net = _network(ctx)
    recipe = _recipe(ctx, _component(ctx))
    infra = _infra(ctx, _profile(ctx), net)
    dist = _dist(ctx, _other_region(ctx))
    pipe = _pipeline(ctx, recipe, infra, dist)
    deletes = {
        "infra": (lambda: ib.delete_infrastructure_configuration(
            infrastructureConfigurationArn=infra),
            lambda: ib.get_infrastructure_configuration(infrastructureConfigurationArn=infra)),
        "dist": (lambda: ib.delete_distribution_configuration(distributionConfigurationArn=dist),
                 lambda: ib.get_distribution_configuration(distributionConfigurationArn=dist)),
        "recipe": (lambda: ib.delete_image_recipe(imageRecipeArn=recipe),
                   lambda: ib.get_image_recipe(imageRecipeArn=recipe)),
    }
    assert len(deletes) == 3, "three referenced resources"
    # The infrastructure configuration and the other two word the same refusal differently.
    want = {
        "infra": ("ResourceDependencyException",
                  f"The resource ARN '{infra}' has dependent resources"),
        "dist": ("ResourceDependencyException", "Resource dependency error: The resource ARN "
                 f"'{dist}' has other resources depended on it."),
        "recipe": ("ResourceDependencyException", "Resource dependency error: The resource ARN "
                   f"'{recipe}' has other resources depended on it."),
    }
    arns = {"infra": infra, "dist": dist, "recipe": recipe}
    got = {}
    for kind, (delete, get) in deletes.items():
        got[kind] = _refusal(delete)
        assert get()["ResponseMetadata"]["HTTPStatusCode"] == 200, f"{kind} no longer resolves"
    assert got == want, f"deletes of the referenced resources: expected {want!r}, got {got!r}"
    ib.delete_image_pipeline(imagePipelineArn=pipe)
    for kind, (delete, get) in deletes.items():
        _poll(lambda d=delete: _code_or_ok(d), lambda c: c != "ResourceDependencyException",
              timeout_s=60.0, interval_s=3.0, description=f"{kind} released")
        got[kind] = _refusal(get)
    want = {
        "infra": ("ResourceNotFoundException", f"The resource ARN '{infra}' was not found."),
        "dist": ("ResourceNotFoundException", "The following required resource "
                 f"'DistributionConfiguration' cannot be found: '{dist}'."),
        "recipe": ("ResourceNotFoundException", "The following required resource 'ImageRecipe' "
                   f"cannot be found: '{recipe}'."),
    }
    assert got == want, f"lookups after the deletes: expected {want!r}, got {got!r}"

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


def _other_region(ctx) -> str:
    # A distribution target must differ from the build region.
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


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


def _refusal(fn, undo=None) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS — after handing the
    response to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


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


def _ami_dist(name: str) -> dict:
    return {"name": f"{name}-{{{{ imagebuilder:buildDate }}}}",
            "amiTags": {"Name": name, "CreatedBy": "EC2ImageBuilder"}}


def _dist(ctx, region, name=None, **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    arn = ib.create_distribution_configuration(
        name=name, distributions=[{"region": region, "amiDistributionConfiguration":
                                   _ami_dist(name)}], tags={"sim2real:managed": "true"}, **kw)["distributionConfigurationArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=arn)))
    return arn


def _code_or_ok(fn) -> str:
    """The error code fn() raises, or "OK" when it succeeds (for polling toward an absence)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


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
    arn = ib.create_image_pipeline(**args)["imagePipelineArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_image_pipeline(imagePipelineArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
