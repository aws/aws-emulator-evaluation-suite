"""ibp-distributed-amis-are-region-scoped-and-outlive-the-deleted-image."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-distributed-amis-are-region-scoped-and-outlive-the-deleted-image"
GROUP = "pipeline-execution"
SERVICES = ["ec2", "iam", "imagebuilder"]

# region-pinned: the task builds its pipeline in us-east-1.
HOME = "us-east-1"
# region-pinned: the task distributes the pipeline's AMI to us-east-2.
DIST = "us-east-2"

#: A build of a one-step component on Amazon Linux 2 takes 20-40 minutes.
_BUILD_DEADLINE_S = 3600.0
#: Interface endpoints reach `available` in a few minutes.
_ENDPOINT_DEADLINE_S = 600.0
#: A fresh instance profile is not visible to Image Builder at once (seconds).
_PROFILE_DEADLINE_S = 180.0
#: Endpoint and terminated-instance ENIs leave the VPC in minutes.
_DRAIN_DEADLINE_S = 600.0

#: The smallest burstable type that runs the build; the launch-template control uses t3.micro.
_BUILD_TYPE = "t3.small"
_CIDR = "10.83.0.0/16"
_SUBNET_CIDR = "10.83.1.0/24"
#: What a build instance with no internet route reaches over PrivateLink: Image Builder for its
#: components, Systems Manager for the build commands, and CloudWatch Logs for the build log. S3
#: (component manager and managed resources) is a gateway endpoint.
_INTERFACE_ENDPOINTS = ("imagebuilder", "ssm", "ssmmessages", "ec2messages", "logs")
_POLICIES = ("EC2InstanceProfileForImageBuilder", "AmazonSSMManagedInstanceCore")
_TAG = {"Key": "sim2real:managed", "Value": "true"}
_TERMINAL = ("AVAILABLE", "FAILED", "CANCELLED")


@tags("axis:happy-path", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A us-east-1 build distributed to us-east-1 and us-east-2 leaves one available, named and
    tagged AMI per Region, each unknown to the other Region; a us-east-1 launch template launches
    only the us-east-1 AMI, and DeleteImage removes the Image Builder image, no AMI or snapshot.
    """
    ib = ctx.client("imagebuilder", region=HOME)
    ec2 = {HOME: ctx.client("ec2", region=HOME), DIST: ctx.client("ec2", region=DIST)}
    tok = ctx.unique_name("sim2real-ibx-")
    net = _network(ctx, tok)
    profile = _profile(ctx, tok)
    # Registered before the build starts, so it pops after every Image Builder delete.
    ctx.on_cleanup(lambda: _drop_amis(ctx, tok))
    recipe_name = f"{tok}-recipe"
    recipe = _recipe(ctx, recipe_name, _component(ctx, tok))
    infra = _infra(ctx, tok, profile, net)
    dist = _distribution(ctx, tok)
    pipeline = _pipeline(ctx, f"{tok}-pipeline", recipe, infra, dist)
    image = _start(ctx, pipeline, recipe_name)

    state = _poll(lambda: _image_state(ib, image), lambda s: s["status"] in _TERMINAL,
                  timeout_s=_budget_s(ctx, _BUILD_DEADLINE_S), interval_s=20.0, ctx=ctx,
                  description="image build terminal")
    assert state["status"] == "AVAILABLE", f"the build ended {state!r}, not AVAILABLE"

    # One AMI per distribution Region, with distinct ids, as Image Builder reports them.
    amis = ib.get_image(imageBuildVersionArn=image)["image"]["outputResources"]["amis"]
    by_region = {a["region"]: a for a in amis}
    assert sorted(by_region) == sorted((HOME, DIST)) and len(amis) == 2, (
        f"output AMIs by Region {[a['region'] for a in amis]!r}, expected one each in "
        f"{[HOME, DIST]!r}"
    )
    ids = {r: by_region[r]["image"] for r in (HOME, DIST)}
    assert ids[HOME] != ids[DIST], f"both Regions report the same AMI id {ids[HOME]!r}"
    listed = ib.list_image_pipeline_images(imagePipelineArn=pipeline)["imageSummaryList"]
    assert [s["arn"] for s in listed] == [image], (
        f"the pipeline lists {[s['arn'] for s in listed]!r}, expected only {image!r}"
    )
    listed_ids = sorted(a["image"] for a in listed[0]["outputResources"]["amis"])
    assert listed_ids == sorted(ids.values()), (
        f"the pipeline's image summary holds AMIs {listed_ids!r}, GetImage {sorted(ids.values())!r}"
    )

    # Each Region's own EC2 registry holds its AMI, named and tagged as configured, on a snapshot.
    snaps = {}
    for region in (HOME, DIST):
        ami = _describe_one(ec2[region], ids[region])
        prefix = f"{tok}-{region}-"
        assert ami["State"] == "available", f"{region} AMI {ids[region]} is {ami['State']!r}"
        assert ami["Name"] == by_region[region]["name"], (
            f"{region} AMI name {ami['Name']!r}, Image Builder says {by_region[region]['name']!r}"
        )
        assert (ami["Name"].startswith(prefix) and len(ami["Name"]) > len(prefix)
                and "{{" not in ami["Name"] and "}}" not in ami["Name"]), (
            f"{region} AMI name {ami['Name']!r} is not {prefix!r} plus an expanded build date"
        )
        got = {t["Key"]: t["Value"] for t in ami.get("Tags", [])}
        want = {"Name": tok, "DistributionRegion": region}
        assert {k: got.get(k) for k in want} == want, (
            f"{region} AMI tags {got!r} do not carry the configured {want!r}"
        )
        snaps[region] = _snapshot_of(ami)
        snap = ec2[region].describe_snapshots(SnapshotIds=[snaps[region]])["Snapshots"][0]
        assert snap["State"] == "completed", f"{region} snapshot is {snap['State']!r}"

    # Each AMI id is unknown to the other Region, both directions.
    for here, there in ((HOME, DIST), (DIST, HOME)):
        got = _refusal(lambda h=here, t=there: ec2[h].describe_images(ImageIds=[ids[t]]))
        want = ("InvalidAMIID.NotFound", f"The image id '[{ids[there]}]' does not exist")
        assert got == want, f"{there}'s AMI described in {here}: expected {want!r}, got {got!r}"

    # A launch template in us-east-1 launches its own Region's AMI (dry run), and one naming the
    # us-east-2 AMI is stored as given but refused at launch.
    subnet = net["subnet"]
    home_lt = _launch_template(ctx, f"{tok}-home", ids[HOME])
    got = _refusal(lambda: ec2[HOME].run_instances(
        LaunchTemplate={"LaunchTemplateId": home_lt, "Version": "$Latest"}, MinCount=1, MaxCount=1,
        SubnetId=subnet, DryRun=True))
    want = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    assert got == want, f"dry-run launch of the home AMI: expected {want!r}, got {got!r}"
    far_lt = _launch_template(ctx, f"{tok}-far", ids[DIST])
    data = ec2[HOME].describe_launch_template_versions(
        LaunchTemplateId=far_lt, Versions=["$Latest"])["LaunchTemplateVersions"][0]
    assert data["LaunchTemplateData"]["ImageId"] == ids[DIST], (
        f"the template stores {data['LaunchTemplateData'].get('ImageId')!r}, "
        f"expected {ids[DIST]!r}"
    )
    got = _refusal(lambda: ec2[HOME].run_instances(
        LaunchTemplate={"LaunchTemplateId": far_lt, "Version": "$Latest"}, MinCount=1, MaxCount=1,
        SubnetId=subnet, DryRun=True))
    want = ("InvalidAMIID.NotFound", f"The image id '[{ids[DIST]}]' does not exist")
    assert got == want, (
        f"dry-run launch of the {DIST} AMI in {HOME}: expected {want!r}, got {got!r}"
    )

    # DeleteImage removes the Image Builder image only: both AMIs and snapshots stay.
    ib.delete_image(imageBuildVersionArn=image)
    _poll(lambda: _resolves(lambda: ib.get_image(imageBuildVersionArn=image)),
          lambda found: not found, timeout_s=_budget_s(ctx, 120.0), interval_s=5.0, ctx=ctx,
          description="deleted image not found")
    got = _refusal(lambda: ib.get_image(imageBuildVersionArn=image))
    want = ("ResourceNotFoundException",
            f"The following required resource 'Image' cannot be found: '{image}'.")
    assert got == want, f"deleted image lookup: expected {want!r}, got {got!r}"
    for region in (HOME, DIST):
        ami = _describe_one(ec2[region], ids[region])
        assert ami["State"] == "available", (
            f"after DeleteImage the {region} AMI is {ami['State']!r}, not available"
        )
        snap = ec2[region].describe_snapshots(SnapshotIds=[snaps[region]])["Snapshots"][0]
        assert snap["State"] == "completed", (
            f"after DeleteImage the {region} snapshot is {snap['State']!r}"
        )

    # Only deregistering in us-east-2 and deleting the snapshot there removes them.
    ec2[DIST].deregister_image(ImageId=ids[DIST])
    _delete_snapshot(ec2[DIST], snaps[DIST])
    got = _refusal(lambda: ec2[DIST].describe_snapshots(SnapshotIds=[snaps[DIST]]))
    want = ("InvalidSnapshot.NotFound", f"The snapshot '{snaps[DIST]}' does not exist.")
    assert got == want, f"deleted {DIST} snapshot lookup: expected {want!r}, got {got!r}"
    ami = _describe_one(ec2[HOME], ids[HOME])
    assert ami["State"] == "available", (
        f"deregistering in {DIST} moved the {HOME} AMI to {ami['State']!r}"
    )


#: A one-step component: the build runs it, no download needed.
_DOC = (
    "name: sim2real-echo\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: Echo\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo build\n"
)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition", ctx=None):
    """Poll probe() until predicate(result); raise at the deadline, naming a spent run budget."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            left = ctx.time_left() if ctx is not None else None
            if left is not None and left <= 6.0:
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; a success fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {resp!r}")


def _resolves(fn) -> bool:
    """Whether fn() succeeds; only a not-found error means it does not (a poll's probe)."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return False
    return True


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _ec2_tags(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [_TAG]}]


def _zone(ec2) -> str:
    """A zone of the build Region offering the build type and every interface endpoint."""
    zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_BUILD_TYPE]}])["InstanceTypeOfferings"]}
    names = [f"com.amazonaws.{HOME}.{s}" for s in _INTERFACE_ENDPOINTS]
    for svc in ec2.describe_vpc_endpoint_services(ServiceNames=names)["ServiceDetails"]:
        zones &= set(svc["AvailabilityZones"])
    assert zones, f"no {HOME} zone offers {_BUILD_TYPE} and all of {_INTERFACE_ENDPOINTS!r}"
    return sorted(zones)[0]


def _network(ctx, tok: str) -> dict:
    """A VPC with one private subnet (no internet route, no public addresses) and the endpoints
    a build instance needs; one teardown net removes it all."""
    ec2 = ctx.client("ec2", region=HOME)
    net: dict = {"sgs": []}
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_ec2_tags("vpc"))["Vpc"]["VpcId"]
    net["vpc"] = vpc
    ctx.on_cleanup(lambda: _drop_network(ctx, net))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    net["subnet"] = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=_zone(ec2),
        TagSpecifications=_ec2_tags("subnet"))["Subnet"]["SubnetId"]
    for role in ("build", "endpoints"):
        net["sgs"].append(ec2.create_security_group(
            VpcId=vpc, GroupName=f"{tok}-{role}", Description=f"sim2real image builder {role}",
            TagSpecifications=_ec2_tags("security-group"))["GroupId"])
    build_sg, endpoint_sg = net["sgs"]
    net["sg"] = build_sg
    ec2.authorize_security_group_ingress(GroupId=endpoint_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "UserIdGroupPairs": [{"GroupId": build_sg}]}])
    main = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(VpcEndpointType="Gateway", VpcId=vpc,
                            ServiceName=f"com.amazonaws.{HOME}.s3", RouteTableIds=[main],
                            TagSpecifications=_ec2_tags("vpc-endpoint"))
    for svc in _INTERFACE_ENDPOINTS:
        ec2.create_vpc_endpoint(VpcEndpointType="Interface", VpcId=vpc,
                                ServiceName=f"com.amazonaws.{HOME}.{svc}",
                                SubnetIds=[net["subnet"]], SecurityGroupIds=[endpoint_sg],
                                PrivateDnsEnabled=True,
                                TagSpecifications=_ec2_tags("vpc-endpoint"))
    states = _poll(lambda: sorted(e["State"].lower() for e in _endpoints(ec2, vpc)),
                   lambda s: len(s) == len(_INTERFACE_ENDPOINTS) + 1
                   and all(x in ("available", "failed", "rejected") for x in s),
                   timeout_s=_budget_s(ctx, _ENDPOINT_DEADLINE_S), interval_s=10.0, ctx=ctx,
                   description="VPC endpoints available")
    assert states == ["available"] * (len(_INTERFACE_ENDPOINTS) + 1), (
        f"VPC endpoint states {states!r}, expected all available"
    )
    routes = ec2.describe_route_tables(RouteTableIds=[main])["RouteTables"][0]["Routes"]
    out = [r for r in routes if r.get("GatewayId") != "local"
           and not str(r.get("GatewayId", "")).startswith("vpce-")]
    assert out == [], f"the build subnet routes out of the VPC: {out!r}"
    return net


def _endpoints(ec2, vpc: str) -> list:
    return [e for e in ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["VpcEndpoints"]
        if e["State"].lower() != "deleted"]


def _drop_network(ctx, net: dict) -> None:
    """Delete the endpoints and any build instance first, wait for the VPC to hold no ENI, then
    delete the groups, the subnet and the VPC; a failed delete raises."""
    ec2 = ctx.client("ec2", region=HOME)
    vpc = net["vpc"]
    eps = [e["VpcEndpointId"] for e in _endpoints(ec2, vpc)]
    if eps:
        failed = ec2.delete_vpc_endpoints(VpcEndpointIds=eps).get("Unsuccessful") or []
        assert not failed, f"VPC endpoint deletes refused: {failed!r}"
    deadline = time.monotonic() + _DRAIN_DEADLINE_S
    while True:
        live = [i["InstanceId"] for r in ec2.describe_instances(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Reservations"]
            for i in r["Instances"] if i["State"]["Name"] != "terminated"]
        if live:
            # The VPC is this check's own, so a live instance in it is its build instance.
            ec2.terminate_instances(InstanceIds=live)
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]
        if not live and not enis and not _endpoints(ec2, vpc):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"VPC {vpc} still holds instances {live!r} and {len(enis)} ENIs")
        time.sleep(10.0)
    gone = ("InvalidGroup.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcID.NotFound")
    if net.get("subnet"):
        _teardown(lambda: ec2.delete_subnet(SubnetId=net["subnet"]), *gone)()
    for sg in reversed(net["sgs"]):
        _teardown(lambda g=sg: ec2.delete_security_group(GroupId=g), *gone)()
    _teardown(lambda: ec2.delete_vpc(VpcId=vpc), *gone)()


def _profile(ctx, tok: str) -> str:
    """An EC2-trusting role with the Image Builder managed policies, in a same-named profile."""
    iam = ctx.client("iam")
    name = f"{tok}-build"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}), Tags=[_TAG])
    for pol in _POLICIES:
        arn = f"arn:aws:iam::aws:policy/{pol}"
        ctx.on_cleanup(_teardown(lambda a=arn: iam.detach_role_policy(RoleName=name, PolicyArn=a),
                                 "NoSuchEntity"))
        iam.attach_role_policy(RoleName=name, PolicyArn=arn)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


_IB_GONE = ("ResourceNotFoundException",)


def _component(ctx, tok: str) -> str:
    ib = ctx.client("imagebuilder", region=HOME)
    arn = ib.create_component(name=f"{tok}-echo", semanticVersion="1.0.0", platform="Linux",
                              data=_DOC, tags={_TAG["Key"]: _TAG["Value"]})[
        "componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_component(componentBuildVersionArn=arn), *_IB_GONE))
    return arn


def _recipe(ctx, name: str, component: str) -> str:
    ib = ctx.client("imagebuilder", region=HOME)
    arn = ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", components=[{"componentArn": component}],
        parentImage=f"arn:aws:imagebuilder:{HOME}:aws:image/amazon-linux-2-x86/x.x.x",
        tags={_TAG["Key"]: _TAG["Value"]})["imageRecipeArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_image_recipe(imageRecipeArn=arn), *_IB_GONE))
    return arn


def _infra(ctx, tok: str, profile: str, net: dict) -> str:
    """The build infrastructure in the private subnet, retrying only the fresh-profile transient."""
    ib = ctx.client("imagebuilder", region=HOME)
    deadline = time.monotonic() + _PROFILE_DEADLINE_S
    while True:
        try:
            arn = ib.create_infrastructure_configuration(
                name=f"{tok}-infra", instanceTypes=[_BUILD_TYPE], instanceProfileName=profile,
                subnetId=net["subnet"], securityGroupIds=[net["sg"]],
                terminateInstanceOnFailure=True, tags={_TAG["Key"]: _TAG["Value"]},
                resourceTags={_TAG["Key"]: _TAG["Value"]},
            )["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "instance profile does not exist" not in msg or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)
    ctx.on_cleanup(_teardown(lambda: ib.delete_infrastructure_configuration(
        infrastructureConfigurationArn=arn), *_IB_GONE))
    return arn


def _distribution(ctx, tok: str) -> str:
    """One AMI distribution per Region, each naming and tagging its AMI after its Region."""
    ib = ctx.client("imagebuilder", region=HOME)
    arn = ib.create_distribution_configuration(
        name=f"{tok}-dist",
        distributions=[{"region": r, "amiDistributionConfiguration": {
            "name": f"{tok}-{r}-{{{{ imagebuilder:buildDate }}}}",
            "amiTags": {"Name": tok, "DistributionRegion": r, _TAG["Key"]: _TAG["Value"]}}}
            for r in (HOME, DIST)],
        tags={_TAG["Key"]: _TAG["Value"]})["distributionConfigurationArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=arn), *_IB_GONE))
    return arn


def _pipeline(ctx, name: str, recipe: str, infra: str, dist: str) -> str:
    ib = ctx.client("imagebuilder", region=HOME)
    # Registered before the create, so it pops after the pipeline delete.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/imagebuilder/pipeline/{name}"))
    arn = ib.create_image_pipeline(
        name=name, imageRecipeArn=recipe, infrastructureConfigurationArn=infra,
        distributionConfigurationArn=dist, imageTestsConfiguration={"imageTestsEnabled": False},
        status="ENABLED", tags={_TAG["Key"]: _TAG["Value"]})["imagePipelineArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_image_pipeline(imagePipelineArn=arn), *_IB_GONE))
    return arn


def _start(ctx, pipeline: str, recipe_name: str) -> str:
    """Start one build; its teardown cancels a running build, terminates its instance and
    deletes the image, which DeleteImage refuses until the cancel settles."""
    ib = ctx.client("imagebuilder", region=HOME)
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/imagebuilder/{recipe_name}"))
    arn = ib.start_image_pipeline_execution(imagePipelineArn=pipeline)["imageBuildVersionArn"]

    def _undo() -> None:
        try:
            status = _image_state(ib, arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in _TERMINAL:
            _teardown(lambda: ib.cancel_image_creation(imageBuildVersionArn=arn), *_IB_GONE)()
        ec2 = ctx.client("ec2", region=HOME)
        ids = [i["InstanceId"] for r in ec2.describe_instances(Filters=[
            {"Name": "tag:Ec2ImageBuilderArn", "Values": [arn]},
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping",
                                                       "stopped"]},
        ])["Reservations"] for i in r["Instances"]]
        if ids:
            ec2.terminate_instances(InstanceIds=ids)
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
                    raise
            time.sleep(10.0)

    ctx.on_cleanup(_undo)
    return arn


def _image_state(ib, arn: str) -> dict:
    return ib.get_image(imageBuildVersionArn=arn)["image"]["state"]


def _describe_one(ec2, ami: str) -> dict:
    images = ec2.describe_images(ImageIds=[ami])["Images"]
    assert [i["ImageId"] for i in images] == [ami], (
        f"DescribeImages for {ami} answered {[i['ImageId'] for i in images]!r}"
    )
    return images[0]


def _snapshot_of(ami: dict) -> str:
    snaps = [b["Ebs"]["SnapshotId"] for b in ami.get("BlockDeviceMappings", []) if "Ebs" in b]
    assert len(snaps) == 1, f"AMI {ami['ImageId']} has EBS snapshots {snaps!r}, expected one"
    return snaps[0]


def _delete_snapshot(ec2, snap: str) -> None:
    """DeleteSnapshot, retried while the just-deregistered AMI still holds the snapshot."""
    deadline = time.monotonic() + 120.0
    while True:
        try:
            ec2.delete_snapshot(SnapshotId=snap)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)


def _drop_amis(ctx, tok: str) -> None:
    """Deregister every AMI named after this run in both Regions, then delete its snapshots."""
    for region in (HOME, DIST):
        ec2 = ctx.client("ec2", region=region)
        images = ec2.describe_images(Owners=["self"], Filters=[
            {"Name": "name", "Values": [f"{tok}-*"]}])["Images"]
        for ami in images:
            _teardown(lambda a=ami["ImageId"], e=ec2: e.deregister_image(ImageId=a),
                      "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable")()
            for b in ami.get("BlockDeviceMappings", []):
                if "Ebs" in b and b["Ebs"].get("SnapshotId"):
                    _delete_snapshot(ec2, b["Ebs"]["SnapshotId"])


def _launch_template(ctx, name: str, ami: str) -> str:
    ec2 = ctx.client("ec2", region=HOME)
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=_ec2_tags("launch-template"))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                             "InvalidLaunchTemplateId.NotFound"))
    return lt


def _reap_log_group(ctx, group: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Delete a log group Image Builder writes for this build until 3 reads find it absent."""
    logs = ctx.client("logs", region=HOME)
    deadline = time.monotonic() + budget_s
    absent = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
            if absent >= reads:
                return
        if time.monotonic() > deadline:
            raise RuntimeError(f"log group {group} keeps reappearing after deletes")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
