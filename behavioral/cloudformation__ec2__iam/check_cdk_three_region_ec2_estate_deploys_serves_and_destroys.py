"""cdk-three-region-ec2-estate-deploys-serves-and-destroys."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "cdk-three-region-ec2-estate-deploys-serves-and-destroys"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2", "iam", "logs", "s3"]

_APP = "cdk_ec2_regional_estate"
# region-pinned: the estate's roles and workload live in us-east-1, as the scenario deploys them.
_PRIMARY_REGION = "us-east-1"
# region-pinned: the scenario deploys one edge stack in each of these two regions.
_EDGE_REGIONS = ("us-west-1", "us-west-2")
# --ci keeps the CLI off a TTY; --no-notices / --no-version-reporting keep it off the network.
_CDK_FLAGS = ("--ci", "--no-version-reporting", "--no-notices")

_BOOTSTRAP_TIMEOUT_S = 900.0
_DEPLOY_TIMEOUT_S = 1500.0
_DESTROY_TIMEOUT_S = 1200.0
_IMAGE_TIMEOUT_S = 900.0
_CONSOLE_TIMEOUT_S = 600.0
#: The runner's teardown budget for this suite (its cloudformation member's 1800 s) less a margin.
#: Teardown bounds its own waits by it: ctx.time_left() counts down the run's budget.
_TEARDOWN_S = 1740.0
#: Teardown time held back from the stack deletes for the steps after them.
_AFTER_STACKS_S = 420.0
_POLL_S = 2.0

_DENIED_ACTIONS = ("ec2:ModifyInstanceAttribute", "ec2:ModifyInstanceMetadataOptions")
#: An action the instance role's managed policy allows and its inline deny does not name.
_ALLOWED_ACTION = "ssm:UpdateInstanceInformation"
_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
#: The read-only role's AWS managed policies, sorted; it also holds the app's S3 Vectors policy.
_READONLY_POLICIES = ["AmazonS3TablesReadOnlyAccess", "ReadOnlyAccess"]
#: The operator role's managed policies: read-only access, never write or administrator access.
_OPERATOR_POLICIES = ["ReadOnlyAccess"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A three-region CDK EC2 estate deploys whole, boots its instances and launches its image.

    `cdk destroy --all` then removes every stack, instance, VPC, image and snapshot in each region.
    """
    ctx.verify_account_safety()
    require_tools("cdk", "node")

    primary, edges = _PRIMARY_REGION, _EDGE_REGIONS
    identity = ctx.client("sts").get_caller_identity()
    account = identity["Account"]
    qualifier = ctx.unique_name("q")[:10]
    prefix = ctx.unique_name("sim2real-ec2mr-")
    state: dict[str, Any] = {
        "account": account,
        "partition": identity["Arn"].split(":")[1],
        "primary": primary,
        "edges": list(edges),
        "regions": [primary, *edges],
        "prefix": prefix,
        "qualifier": qualifier,
        "toolkit": ctx.unique_name("sim2real-cdktk-"),
        "stacks": {
            "AppRoles": (primary, f"{prefix}-AppRoles"),
            "Workload": (primary, f"{prefix}-Workload"),
            **{_edge(region): (region, f"{prefix}-{_edge(region)}") for region in edges},
        },
        "resources": {},
        "images": set(),
        "snapshots": set(),
    }
    work = _stage_app(ctx, _APP)
    # Registered before anything exists, so a run that fails anywhere still reaps all of it.
    ctx.on_cleanup(lambda: _teardown(ctx, state))

    context = {
        "account": account, "region": primary, "edge_regions": ",".join(edges),
        "prefix": prefix, "qualifier": qualifier,
        "azs": ",".join(_zones(_client(ctx, "ec2", primary))),
        "edge_azs": ";".join(",".join(_zones(_client(ctx, "ec2", r))) for r in edges),
    }

    _bootstrap(ctx, state)
    try:
        _cdk(ctx, work, ["deploy", "--all", "--require-approval", "never", "--concurrency", "4",
                         "--tags", f"sim2real={CHECK}"], context, timeout_s=_DEPLOY_TIMEOUT_S)
    finally:
        _record_resources(ctx, state)

    # 1. every stack is CREATE_COMPLETE in its own region.
    outputs: dict[str, dict[str, str]] = {}
    for part, (region, name) in state["stacks"].items():
        stack = _client(ctx, "cloudformation", region).describe_stacks(
            StackName=name)["Stacks"][0]
        assert stack["StackStatus"] == "CREATE_COMPLETE", (
            f"stack {name!r} in {region} is {stack['StackStatus']!r}, expected CREATE_COMPLETE"
        )
        assert stack["StackId"].split(":")[3] == region, (
            f"stack {name!r} deployed to {region} has id {stack['StackId']!r}"
        )
        outputs[part] = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

    _assert_edge_stacks_are_regional(ctx, state, outputs)
    _assert_app_roles(ctx, state, outputs["AppRoles"])
    _assert_workload_instances(ctx, outputs["Workload"])
    _assert_workload_network(ctx, outputs["Workload"])
    _assert_instance_role_denies(ctx, outputs["Workload"])
    _assert_image_launches(ctx, state, outputs["Workload"])
    _assert_instances_boot(ctx, state, outputs)

    # 2. destroy removes every stack in every region and what each owns.
    _cdk(ctx, work, ["destroy", "--all", "--force"], context, timeout_s=_DESTROY_TIMEOUT_S)
    for region, name in state["stacks"].values():
        gone = _error(f"DescribeStacks on destroyed stack {name} in {region}",
                      lambda region=region, name=name: _client(
                          ctx, "cloudformation", region).describe_stacks(StackName=name))
        assert gone == ("ValidationError", f"Stack with id {name} does not exist"), (
            f"after `cdk destroy --all`, DescribeStacks on {name!r} in {region} returned {gone!r}"
        )
    _assert_owned_resources_gone(ctx, state, outputs)


def _assert_edge_stacks_are_regional(ctx, state, outputs) -> None:
    """Each region's edge stack holds its own VPC and instance, which only that region lists."""
    edge = {region: outputs[_edge(region)] for region in state["edges"]}
    vpcs = [out["VpcId"] for out in edge.values()]
    assert len(set(vpcs)) == len(vpcs), f"the edge stacks report VPCs {vpcs!r}"
    for region, out in edge.items():
        ec2 = _client(ctx, "ec2", region)
        instance = ec2.describe_instances(
            InstanceIds=[out["InstanceId"]])["Reservations"][0]["Instances"][0]
        placed = {
            "vpc": instance["VpcId"], "subnet": instance["SubnetId"],
            "ip": instance["PrivateIpAddress"], "public_ip": instance.get("PublicIpAddress"),
            "tokens": instance["MetadataOptions"]["HttpTokens"],
        }
        assert placed == {"vpc": out["VpcId"], "subnet": out["PublicSubnetId"],
                          "ip": out["PrivateIPOfInstance"], "public_ip": None,
                          "tokens": "required"}, (
            f"the edge instance in {region} is placed {placed!r}; its stack outputs {out!r}"
        )
        export = f"{state['stacks'][_edge(region)][1]}-InstanceId"
        exported = [
            e["Value"]
            for page in _client(ctx, "cloudformation", region).get_paginator(
                "list_exports").paginate()
            for e in page["Exports"] if e["Name"] == export
        ]
        assert exported == [out["InstanceId"]], (
            f"export {export!r} in {region} holds {exported!r}, expected that region's instance "
            f"{out['InstanceId']!r}"
        )
    # Every region refuses the instance another region runs.
    running = {state["primary"]: outputs["Workload"]["InstanceId"],
               **{region: out["InstanceId"] for region, out in edge.items()}}
    for region in running:
        for other, instance_id in running.items():
            if other == region:
                continue
            refused = _error(f"DescribeInstances in {region} for {other}'s instance",
                             lambda region=region, instance_id=instance_id: _client(
                                 ctx, "ec2", region).describe_instances(InstanceIds=[instance_id]))
            code, message = refused
            assert code == "InvalidInstanceID.NotFound", (
                f"DescribeInstances in {region} for the instance {instance_id!r} running in "
                f"{other} returned {refused!r}"
            )
            assert message == f"The instance ID '{instance_id}' does not exist", (
                f"DescribeInstances in {region} for {instance_id!r} refused with {message!r}"
            )


def _assert_app_roles(ctx, state, out) -> None:
    """The app roles read only: the operator may not create users, Bedrock's role holds nothing."""
    iam = ctx.client("iam")
    account = {"AWS": f"arn:{state['partition']}:iam::{state['account']}:root"}
    readonly = _role_holds(iam, out["ReadOnlyRoleName"])
    want = {"trust": [account], "aws": _READONLY_POLICIES,
            "customer": [out["VectorsPolicyName"]], "inline": 0}
    assert readonly == want, f"the read-only role trusts and holds {readonly!r}, expected {want!r}"
    assert out["VectorsPolicyName"] == f"{state['prefix']}-s3vectors-ro", out["VectorsPolicyName"]
    bedrock = _role_holds(iam, out["BedrockRoleName"])
    want = {"trust": [{"Service": "bedrock.amazonaws.com"}], "aws": [], "customer": [],
            "inline": 0}
    assert bedrock == want, (
        f"the Bedrock role trusts and holds {bedrock!r}, expected to trust only "
        f"bedrock.amazonaws.com and to hold no policy"
    )

    operator = out["AdminRoleName"]
    held = _role_holds(iam, operator)
    want = {"trust": [account], "aws": _OPERATOR_POLICIES, "customer": [], "inline": 0}
    assert held == want, f"role {operator!r} trusts and holds {held!r}, expected {want!r}"
    arn = iam.get_role(RoleName=operator)["Role"]["Arn"]
    expected = {"iam:CreateUser": "implicitDeny", "s3:ListAllMyBuckets": "allowed"}

    def decisions() -> dict[str, str]:
        results = iam.simulate_principal_policy(
            PolicySourceArn=arn, ActionNames=sorted(expected))["EvaluationResults"]
        return {r["EvalActionName"]: r["EvalDecision"] for r in results}

    # A role's policies just attached can take a short while to reach the simulator.
    got = _poll_until(ctx, decisions, lambda d: d == expected, timeout_s=120.0,
                      description=f"the simulator to evaluate {operator}'s policies")
    assert got == expected, f"role {operator!r} evaluates to {got!r}"


def _role_holds(iam, role: str) -> dict:
    """`role`'s trust principals, AWS and customer managed policy names, and inline count."""
    statements = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"]
    arns = [entry["PolicyArn"]
            for listing in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role)
            for entry in listing["AttachedPolicies"]]
    return {"trust": [statement["Principal"] for statement in statements],
            "aws": sorted(a.rsplit("/", 1)[1] for a in arns if ":iam::aws:policy/" in a),
            "customer": sorted(a.rsplit("/", 1)[1] for a in arns if ":iam::aws:policy/" not in a),
            "inline": len(iam.list_role_policies(RoleName=role)["PolicyNames"])}


def _assert_workload_instances(ctx, out) -> None:
    """The three workload instances run where the outputs say, none with a public IP."""
    ec2 = _client(ctx, "ec2", _PRIMARY_REGION)
    ids = {"web": out["InstanceId"], "template": out["LaunchTemplateInstanceId"],
           "private": out["PrivateInstanceId"]}
    found = {
        i["InstanceId"]: i
        for r in ec2.describe_instances(InstanceIds=list(ids.values()))["Reservations"]
        for i in r["Instances"]
    }
    by_role = {role: found[iid] for role, iid in ids.items()}
    expected = {
        "web": (out["PublicSubnetId"], out["PrivateIPOfInstanceWithoutLaunchTemplate"]),
        "template": (out["PublicSubnetId"], out["PrivateIPOfInstanceWithLaunchTemplate"]),
        "private": (out["PrivateSubnetId"], out["PrivateInstancePrivateIp"]),
    }
    for role, instance in by_role.items():
        seen = (instance["State"]["Name"], instance["VpcId"], instance["SubnetId"],
                instance["PrivateIpAddress"], instance.get("PublicIpAddress"),
                instance["MetadataOptions"]["HttpTokens"], instance["InstanceType"])
        assert seen == ("running", out["VpcId"], *expected[role], None, "required", "t3.micro"), (
            f"the {role} instance {instance['InstanceId']!r} is {seen!r}, expected "
            f"{('running', out['VpcId'], *expected[role], None, 'required', 't3.micro')!r}"
        )
    running = [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(Filters=[
            {"Name": "vpc-id", "Values": [out["VpcId"]]},
            {"Name": "instance-state-name", "Values": ["running"]}])
        for r in page["Reservations"] for i in r["Instances"]
    ]
    assert sorted(running) == sorted(ids.values()) and len(running) == int(out["NUMEC2Running"]), (
        f"VPC {out['VpcId']!r} runs {sorted(running)!r}, expected the stack's "
        f"{out['NUMEC2Running']} instances {sorted(ids.values())!r}"
    )

    web, template = by_role["web"], by_role["template"]
    profile = web.get("IamInstanceProfile", {}).get("Arn", "")
    assert profile.endswith(f":instance-profile/{out['InstanceProfileName']}"), (
        f"the web instance carries instance profile {profile!r}, expected "
        f"{out['InstanceProfileName']!r}"
    )
    for role, instance in (("web", web), ("template", template)):
        groups = [g["GroupId"] for g in instance["SecurityGroups"]]
        assert groups == [out["SecurityGroupId"]], (
            f"the {role} instance is in groups {groups!r}, expected [{out['SecurityGroupId']!r}]"
        )
    template_tags = {t["Key"]: t["Value"] for t in template.get("Tags", [])}
    launched_from = (template_tags.get("aws:ec2launchtemplate:id"),
                     template_tags.get("aws:ec2launchtemplate:version"))
    assert launched_from == (out["LaunchTemplateId"], "1"), (
        f"the template instance was launched from {launched_from!r}, expected "
        f"({out['LaunchTemplateId']!r}, '1')"
    )
    root = [m["Ebs"]["VolumeId"] for m in template["BlockDeviceMappings"]
            if m["DeviceName"] == template["RootDeviceName"]]
    assert len(root) == 1, (
        f"the template instance's mappings are {template['BlockDeviceMappings']!r}"
    )
    volume = ec2.describe_volumes(VolumeIds=root)["Volumes"][0]
    assert (volume["Size"], volume["VolumeType"]) == (8, "gp3"), (
        f"the template instance's root volume is {volume['Size']!r} GiB {volume['VolumeType']!r}, "
        f"expected the launch template's 8 GiB gp3"
    )


def _assert_workload_network(ctx, out) -> None:
    """Only the public subnet routes to the gateway; ingress is the VPC; default SG is empty."""
    ec2 = _client(ctx, "ec2", _PRIMARY_REGION)
    vpc_id = out["VpcId"]
    cidr = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["CidrBlock"]

    def default_routes(subnet: str) -> list[str]:
        tables = ec2.describe_route_tables(Filters=[
            {"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"]
        assert len(tables) == 1, f"subnet {subnet!r} is associated with {tables!r}"
        return [r.get("GatewayId", "") for r in tables[0]["Routes"]
                if r.get("DestinationCidrBlock") == "0.0.0.0/0"]

    public = default_routes(out["PublicSubnetId"])
    assert len(public) == 1 and public[0].startswith("igw-"), (
        f"the public subnet's default routes are {public!r}, expected one to an internet gateway"
    )
    private = default_routes(out["PrivateSubnetId"])
    assert private == [], f"the isolated subnet has default routes {private!r}"

    group = ec2.describe_security_groups(GroupIds=[out["SecurityGroupId"]])["SecurityGroups"][0]
    ingress = sorted(
        (p["IpProtocol"], p["FromPort"], p["ToPort"], r["CidrIp"])
        for p in group["IpPermissions"] for r in p.get("IpRanges", [])
    )
    ports = sorted(int(out[k]) for k in ("OpenSSHPort", "OpenHTTPPort", "OpenHTTPsPort"))
    assert ingress == [("tcp", port, port, cidr) for port in ports], (
        f"group {out['SecurityGroupId']!r} admits {ingress!r}, expected ports {ports!r} from the "
        f"VPC CIDR {cidr!r} only"
    )
    attached = ec2.describe_network_interfaces(Filters=[
        {"Name": "group-id", "Values": [out["UnusedSecurityGroupId"]]}])["NetworkInterfaces"]
    assert attached == [], (
        f"the unused group {out['UnusedSecurityGroupId']!r} is attached to "
        f"{[n['NetworkInterfaceId'] for n in attached]!r}"
    )
    default = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(default) == 1, f"VPC {vpc_id!r} has default groups {default!r}"
    rules = (default[0]["IpPermissions"], default[0]["IpPermissionsEgress"])
    assert rules == ([], []), (
        f"the VPC's default group keeps rules {rules!r}; the app restricts it to none"
    )


def _assert_instance_role_denies(ctx, out) -> None:
    """The instance role's inline policy denies both modify actions; its managed policy allows."""
    iam = ctx.client("iam")
    expected = {action: "explicitDeny" for action in _DENIED_ACTIONS}
    expected[_ALLOWED_ACTION] = "allowed"
    assert (out["RestrictedActionModifyInstanceAttribute"],
            out["RestrictedActionModifyInstanceMetadataOptions"]) == _DENIED_ACTIONS, out

    def decisions() -> dict[str, str]:
        results = iam.simulate_principal_policy(
            PolicySourceArn=out["RoleArn"], ActionNames=sorted(expected))["EvaluationResults"]
        return {r["EvalActionName"]: r["EvalDecision"] for r in results}

    # A role's policies just written can take a short while to reach the simulator.
    got = _poll_until(ctx, decisions, lambda d: d == expected, timeout_s=120.0,
                      description=f"the simulator to evaluate {out['RoleName']}'s policies")
    assert got == expected, f"SimulatePrincipalPolicy on {out['RoleName']!r} decided {got!r}"


def _assert_image_launches(ctx, state, out) -> None:
    """The image made from the web instance becomes available and a dry-run launch of it passes."""
    ec2 = _client(ctx, "ec2", _PRIMARY_REGION)
    made = _physical_ids(state, "Workload", "Custom::AWS")
    assert len(made) == 1 and made[0].startswith("ami-"), (
        f"the image custom resource's physical ids are {made!r}, expected one image id"
    )
    image_id = made[0]
    state["images"].add(image_id)

    def images() -> list[dict]:
        return ec2.describe_images(Owners=["self"], Filters=[
            {"Name": "name", "Values": [out["AMIName"]]}])["Images"]

    found = _poll_until(ctx, images,
                        lambda imgs: len(imgs) == 1 and imgs[0]["State"] != "pending",
                        timeout_s=_IMAGE_TIMEOUT_S, description=f"image {image_id} to be made")
    for image in found:
        state["snapshots"].update(m["Ebs"]["SnapshotId"] for m in image["BlockDeviceMappings"]
                                  if m.get("Ebs", {}).get("SnapshotId"))
    assert [(i["ImageId"], i["State"]) for i in found] == [(image_id, "available")], (
        f"the images named {out['AMIName']!r} are "
        f"{[(i['ImageId'], i['State']) for i in found]!r}, expected [({image_id!r}, 'available')]"
    )
    image = found[0]
    assert image["Description"] == "AMI created from existing EC2 instance using CDK", image
    root = [m for m in image["BlockDeviceMappings"] if m["DeviceName"] == image["RootDeviceName"]]
    assert len(root) == 1 and root[0]["Ebs"]["SnapshotId"].startswith("snap-"), (
        f"image {image_id!r} maps its root {image['RootDeviceName']!r} as {root!r}"
    )
    snapshot = ec2.describe_snapshots(SnapshotIds=[root[0]["Ebs"]["SnapshotId"]])["Snapshots"][0]
    assert snapshot["State"] == "completed", f"the image's root snapshot is {snapshot!r}"

    def dry_run() -> None:
        launched = ec2.run_instances(ImageId=image_id, InstanceType="t3.micro", MinCount=1,
                                     MaxCount=1, SubnetId=out["PrivateSubnetId"], DryRun=True)
        # A target that ignores DryRun launched one; it is terminated before the failure.
        ids = [i["InstanceId"] for i in launched.get("Instances", [])]
        if ids:
            ec2.terminate_instances(InstanceIds=ids)

    refused = _error(f"dry-run RunInstances of {image_id}", dry_run)
    assert refused == _DRY_RUN, f"a dry-run launch of image {image_id!r} returned {refused!r}"


def _assert_instances_boot(ctx, state, outputs) -> None:
    """The private and every edge instance run their user data and print to their consoles."""
    prefix = state["prefix"]
    expected = [(state["primary"], outputs["Workload"]["PrivateInstanceId"],
                 f"{prefix} private instance booted")]
    expected += [(region, outputs[_edge(region)]["InstanceId"],
                  f"{prefix} edge instance booted in {region}") for region in state["edges"]]
    for region, instance_id, marker in expected:
        ec2 = _client(ctx, "ec2", region)
        text = _poll_until(
            ctx, lambda ec2=ec2, instance_id=instance_id: _console(ec2, instance_id),
            lambda t, marker=marker: marker in t, timeout_s=_CONSOLE_TIMEOUT_S,
            description=f"{marker!r} on the console of {instance_id}")
        assert marker in text, (
            f"the console of {instance_id!r} in {region} does not show {marker!r}; its tail is "
            f"{text[-600:]!r}"
        )


def _console(ec2, instance_id: str) -> str:
    """The instance's latest serial console output; "" before it has any (botocore decodes it)."""
    return ec2.get_console_output(InstanceId=instance_id, Latest=True).get("Output") or ""


def _assert_owned_resources_gone(ctx, state, outputs) -> None:
    """Every instance is terminated, and each VPC, image, snapshot, template and role is gone."""
    primary = state["primary"]
    work = outputs["Workload"]
    instances = [(primary, work[key]) for key in
                 ("InstanceId", "LaunchTemplateInstanceId", "PrivateInstanceId")]
    instances += [(region, outputs[_edge(region)]["InstanceId"]) for region in state["edges"]]
    for region, instance_id in instances:
        ec2 = _client(ctx, "ec2", region)
        status = _poll_until(
            ctx, lambda ec2=ec2, instance_id=instance_id: ec2.describe_instances(
                InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["State"]["Name"],
            lambda s: s == "terminated", timeout_s=300.0,
            description=f"instance {instance_id} to terminate")
        assert status == "terminated", f"after destroy, instance {instance_id!r} is {status!r}"
    vpcs = [(primary, work["VpcId"])]
    vpcs += [(region, outputs[_edge(region)]["VpcId"]) for region in state["edges"]]
    for region, vpc_id in vpcs:
        gone = _error(f"DescribeVpcs on {vpc_id}", lambda region=region, vpc_id=vpc_id: _client(
            ctx, "ec2", region).describe_vpcs(VpcIds=[vpc_id]))
        code, message = gone
        assert code == "InvalidVpcID.NotFound", (
            f"after destroy, DescribeVpcs on {vpc_id!r} in {region} returned {gone!r}"
        )
        assert message == f"The vpc ID '{vpc_id}' does not exist", (
            f"after destroy, DescribeVpcs on {vpc_id!r} refused with {message!r}"
        )

    ec2 = _client(ctx, "ec2", _PRIMARY_REGION)
    for image_id in sorted(state["images"]):
        left = _poll_until(
            ctx, lambda image_id=image_id: ec2.describe_images(Owners=["self"], Filters=[
                {"Name": "image-id", "Values": [image_id]}])["Images"],
            lambda imgs: imgs == [], timeout_s=300.0,
            description=f"image {image_id} to be deregistered")
        assert left == [], f"after destroy, image {image_id!r} is still listed: {left!r}"
    for snapshot_id in sorted(state["snapshots"]):
        def probe(snapshot_id=snapshot_id) -> tuple[str, str] | None:
            try:
                ec2.describe_snapshots(SnapshotIds=[snapshot_id])
            except ClientError as exc:
                return (str(exc.response["Error"]["Code"]),
                        str(exc.response["Error"].get("Message", "")))
            return None
        gone = _poll_until(ctx, probe, lambda g: g is not None, timeout_s=300.0,
                           description=f"snapshot {snapshot_id} to be deleted")
        assert gone == ("InvalidSnapshot.NotFound",
                        f"The snapshot '{snapshot_id}' does not exist."), (
            f"after destroy, the image's snapshot {snapshot_id!r} answered {gone!r}"
        )
    template = work["LaunchTemplateId"]
    gone = _error("DescribeLaunchTemplates on the destroyed template",
                  lambda: ec2.describe_launch_templates(LaunchTemplateIds=[template]))
    assert gone == ("InvalidLaunchTemplateId.NotFound",
                    "At least one of the launch templates specified in the request does not "
                    "exist."), f"after destroy, launch template {template!r} answered {gone!r}"
    iam = ctx.client("iam")
    readonly, role, profile = (outputs["AppRoles"]["ReadOnlyRoleName"], work["RoleName"],
                               work["InstanceProfileName"])
    for label, probe, message in (
        ("instance role", lambda: iam.get_role(RoleName=role),
         f"The role with name {role} cannot be found."),
        ("instance profile", lambda: iam.get_instance_profile(InstanceProfileName=profile),
         f"Instance Profile {profile} cannot be found."),
        ("read-only role", lambda: iam.get_role(RoleName=readonly),
         f"The role with name {readonly} cannot be found."),
    ):
        gone = _error(f"{label} probe", probe)
        assert gone == ("NoSuchEntity", message), f"after destroy, the {label} answered {gone!r}"


def _edge(region: str) -> str:
    """The stack part of the edge stack in `region`."""
    return f"EC2Edge-{region}"


def _client(ctx, service: str, region: str):
    """A client for `service` in `region`."""
    return ctx.client(service, region=region)


def _zones(ec2) -> list[str]:
    """Standard availability zones, sorted: no local or wavelength zones, none needing opt-in."""
    zones = ec2.describe_availability_zones()["AvailabilityZones"]
    return sorted(
        z["ZoneName"]
        for z in zones
        if z.get("State", "available") == "available"
        and z.get("ZoneType", "availability-zone") == "availability-zone"
        and z.get("OptInStatus", "opt-in-not-required") == "opt-in-not-required"
    )


def _physical_ids(state, part: str, resource_type: str) -> list[str]:
    """The recorded physical ids of `resource_type` in the stack `part`."""
    return [pid for rtype, pid, _ in state["resources"].get(part, []) if rtype == resource_type]


def _record_resources(ctx, state) -> None:
    """Record every stack's (type, physical id, logical id), merged so a deleted stack keeps it.

    A stack is read by its id once known, which still lists a deleted stack's resources.
    """
    ids = state.setdefault("stack_ids", {})
    for part, (region, name) in state["stacks"].items():
        cfn = _client(ctx, "cloudformation", region)
        try:
            if part not in ids:
                ids[part] = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
            found = [
                (r["ResourceType"], r["PhysicalResourceId"], r["LogicalResourceId"])
                for page in cfn.get_paginator("list_stack_resources").paginate(
                    StackName=ids[part])
                for r in page["StackResourceSummaries"]
                if r.get("PhysicalResourceId")
            ]
        except ClientError as exc:
            if _stack_missing(exc):
                continue
            raise
        known = state["resources"].setdefault(part, [])
        known.extend(row for row in found if row not in known)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _raise_if_budget_spent(ctx, what: str) -> None:
    """A wait the run budget ended is not graded."""
    if _budget_spent(ctx):
        raise TimeoutError(f"the run budget ended while waiting for {what}; not graded")


def _poll_until(ctx, probe, predicate, *, timeout_s: float, description: str):
    """Poll probe() every 2 s until predicate(result) holds; return the final result."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last = probe()
    while not predicate(last) and time.monotonic() < deadline:
        time.sleep(_POLL_S)
        last = probe()
    if not predicate(last):
        _raise_if_budget_spent(ctx, description)
    return last


def _error(label: str, fn) -> tuple[str, str]:
    """The AWS `(code, message)` a call raises; raises naming `label` if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return str(exc.response["Error"]["Code"]), str(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the {label} call succeeded but was expected to be refused")


def _stack_missing(exc: ClientError) -> bool:
    """True only for CloudFormation's own not-found refusal for a stack name."""
    error = exc.response["Error"]
    return error["Code"] == "ValidationError" and "does not exist" in str(error.get("Message", ""))


def _stage_app(ctx, name: str) -> Path:
    """Copy `deployments/<name>` into a temp dir so `cdk.out` never lands in the repo."""
    source = Path(__file__).parent / "deployments" / name
    assert source.is_dir(), (
        f"the CDK app this check references is missing from disk: {source} does not exist "
        f"(artifact defect, not a missing prerequisite)"
    )
    assert (source / "app.py").is_file() and (source / "cdk.json").is_file(), (
        f"the CDK app at {source} is incomplete: app.py present={(source / 'app.py').is_file()}, "
        f"cdk.json present={(source / 'cdk.json').is_file()}"
    )
    work = Path(tempfile.mkdtemp(prefix=f"sim2real-{name}-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    staged = work / name
    shutil.copytree(source, staged, ignore=shutil.ignore_patterns(
        "cdk.out", "out-*", ".venv", "__pycache__", "node_modules"))
    return staged


def _bootstrap(ctx, state) -> None:
    """`cdk bootstrap` every region for one per-run qualifier, in a scratch cwd of its own."""
    ctx.verify_account_safety()
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-ec2mr-boot-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    command = [
        "cdk", "bootstrap",
        *(f"aws://{state['account']}/{region}" for region in state["regions"]),
        "--qualifier", state["qualifier"],
        "--toolkit-stack-name", state["toolkit"],
        "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
        # The staging buckets' names do not carry the sim2real prefix, so tag them via the stack.
        "--tags", f"sim2real={CHECK}",
        *_CDK_FLAGS,
    ]
    _run_cli(ctx, command, scratch, _BOOTSTRAP_TIMEOUT_S,
             f"`cdk bootstrap` for qualifier {state['qualifier']!r}")


def _cdk(ctx, work: Path, args: list[str], context: dict[str, str], *,
         timeout_s: float) -> None:
    """Run the CDK CLI in *work* with the app's context; asserts it exits 0."""
    ctx.verify_account_safety()
    cmd = ["cdk", *args, *_CDK_FLAGS, "--no-color"]
    for key, value in context.items():
        cmd += ["--context", f"{key}={value}"]
    _run_cli(ctx, cmd, work, timeout_s, f"`cdk {' '.join(args[:2])}`")


def _run_cli(ctx, cmd: list[str], cwd: Path, timeout_s: float, what: str) -> None:
    """Run `cmd` in `cwd` under the run budget; asserts it exits 0, quoting the output tail."""
    try:
        result = subprocess.run(cmd, cwd=cwd, env=ctx.subprocess_env(), capture_output=True,
                                text=True, timeout=_budget_s(ctx, timeout_s))
    except subprocess.TimeoutExpired:
        _raise_if_budget_spent(ctx, what)
        raise
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}, expected 0; output tail: "
        f"{(result.stdout + result.stderr)[-1500:]!r}"
    )


def _delete_stacks_and_wait(ctx, stacks: list[tuple[str, str]], timeout_s: float) -> None:
    """Delete every `(region, name)` stack at once and poll all of them to gone.

    A stack that reaches DELETE_FAILED is deleted once more once the others settle; raises naming
    every stack still not gone.
    """
    failed = _delete_and_settle(ctx, stacks, timeout_s)
    if failed:
        failed = _delete_and_settle(ctx, failed, timeout_s)
    if failed:
        raise AssertionError(f"stacks {failed!r} were not deleted during teardown")


def _delete_and_settle(ctx, stacks: list[tuple[str, str]],
                       timeout_s: float) -> list[tuple[str, str]]:
    """Delete *stacks* and wait until each is gone or DELETE_FAILED; the ones not gone."""
    pending = []
    for region, name in stacks:
        try:
            _client(ctx, "cloudformation", region).delete_stack(StackName=name)
            pending.append((region, name))
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
    failed: list[tuple[str, str]] = []
    deadline = time.monotonic() + timeout_s
    while pending and time.monotonic() <= deadline:
        for region, name in list(pending):
            try:
                status = _client(ctx, "cloudformation", region).describe_stacks(
                    StackName=name)["Stacks"][0]["StackStatus"]
            except ClientError as exc:
                if not _stack_missing(exc):
                    raise
                status = "DELETE_COMPLETE"
            if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
                pending.remove((region, name))
                if status == "DELETE_FAILED":
                    failed.append((region, name))
        if pending:
            time.sleep(_POLL_S)
    return failed + pending


def _empty_and_delete_bucket(ctx, bucket: str, region: str) -> None:
    """Purge every version and delete marker, then the bucket."""
    s3 = _client(ctx, "s3", region)
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(_POLL_S)


def _image_ids(ctx, state) -> set[str]:
    """The run's image ids: recorded by the stack, or listed under the app's exact image name."""
    ids = set(state["images"]) | set(_physical_ids(state, "Workload", "Custom::AWS"))
    images = _client(ctx, "ec2", _PRIMARY_REGION).describe_images(Owners=["self"], Filters=[
        {"Name": "name", "Values": [f"{state['prefix']}-ami"]}])["Images"]
    for image in images:
        ids.add(image["ImageId"])
        state["snapshots"].update(m["Ebs"]["SnapshotId"] for m in image["BlockDeviceMappings"]
                                  if m.get("Ebs", {}).get("SnapshotId"))
    return {i for i in ids if i.startswith("ami-")}


def _deregister_image(ctx, image_id: str) -> None:
    """Deregister one image with its snapshots; an image already gone is fine."""
    try:
        _client(ctx, "ec2", _PRIMARY_REGION).deregister_image(ImageId=image_id,
                                                              DeleteAssociatedSnapshots=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidAMIID.NotFound",
                                                 "InvalidAMIID.Unavailable"):
            raise


def _delete_snapshot(ctx, snapshot_id: str) -> None:
    """Delete one snapshot; a snapshot already gone is fine."""
    try:
        _client(ctx, "ec2", _PRIMARY_REGION).delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _bootstrap_remnants(ctx, state) -> list[str]:
    """What bootstrap left behind in any region, by exact name. Never a prefix sweep."""
    qualifier, account = state["qualifier"], state["account"]
    remaining: list[str] = []
    for region in state["regions"]:
        try:
            status = _client(ctx, "cloudformation", region).describe_stacks(
                StackName=state["toolkit"])["Stacks"][0]["StackStatus"]
            if status != "DELETE_COMPLETE":
                remaining.append(f"toolkit stack {state['toolkit']} in {region} in {status}")
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
        staging = _staging_bucket(state, region)
        try:
            _client(ctx, "s3", region).head_bucket(Bucket=staging)
            remaining.append(f"staging bucket {staging}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
                raise
        try:
            _client(ctx, "ssm", region).get_parameter(Name=f"/cdk-bootstrap/{qualifier}/version")
            remaining.append(f"bootstrap version parameter in {region}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        repository = f"cdk-{qualifier}-container-assets-{account}-{region}"
        try:
            _client(ctx, "ecr", region).describe_repositories(repositoryNames=[repository])
            remaining.append(f"container assets repository {repository}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise
    iam = ctx.client("iam")
    roles = [role["RoleName"] for page in iam.get_paginator("list_roles").paginate()
             for role in page["Roles"] if role["RoleName"].startswith(f"cdk-{qualifier}-")]
    if roles:
        remaining.append(f"bootstrap roles {roles!r}")
    return remaining


def _staging_bucket(state, region: str) -> str:
    """The bootstrap staging bucket's name in `region`."""
    return f"cdk-{state['qualifier']}-assets-{state['account']}-{region}"


def _teardown(ctx, state) -> None:
    """Delete every app stack in every region, the image they made, then bootstrap itself.

    Every step runs; each failure is collected and the teardown raises naming all of them.
    """
    errors: list[str] = []
    done: dict[str, bool] = {}
    for label, fn in _teardown_steps(ctx, state, done):
        try:
            fn()
            done[label] = True
        except Exception as exc:  # noqa: BLE001 — collected and raised below, never swallowed
            errors.append(f"{label}: {exc!r}")
            done[label] = False
    if errors:
        raise AssertionError("teardown left residue: " + "; ".join(errors))


def _teardown_steps(ctx, state, done: dict[str, bool]):
    """Yield the teardown's `(label, step)` pairs in order; later ones read what earlier did."""
    end = time.monotonic() + _TEARDOWN_S

    def left(reserve: float = 0.0) -> float:
        return max(1.0, end - reserve - time.monotonic())

    regions = state["regions"]
    stacks = list(state["stacks"].values())
    yield "stack resource inventory", lambda: _record_resources(ctx, state)
    apps = f"app stacks {stacks}"
    yield apps, lambda: _delete_stacks_and_wait(ctx, stacks, left(_AFTER_STACKS_S))
    # A stack a timed-out deploy kept creating may hold resources the first inventory missed.
    yield "stack resource inventory after delete", lambda: _record_resources(ctx, state)
    images: set[str] = set()
    yield "image lookup", lambda: images.update(_image_ids(ctx, state))
    for image_id in sorted(images):
        yield f"image {image_id}", lambda image_id=image_id: _deregister_image(ctx, image_id)
    for snapshot_id in sorted(state["snapshots"]):
        yield (f"snapshot {snapshot_id}",
               lambda snapshot_id=snapshot_id: _delete_snapshot(ctx, snapshot_id))
    for part, (region, _) in state["stacks"].items():
        logs = _client(ctx, "logs", region)
        for fn in _physical_ids(state, part, "AWS::Lambda::Function"):
            name = f"/aws/lambda/{fn}"
            # Never below the time its three absent reads take, so a gone group is not residue.
            yield (f"log group {name} in {region}",
                   lambda logs=logs, name=name: _reap_log_group(
                       logs, name, budget_s=max(10.0, min(180.0, left(120.0)))))
    if done.get(apps):
        for region in regions:
            staging = _staging_bucket(state, region)
            yield (f"staging bucket {staging}",
                   lambda staging=staging, region=region: _empty_and_delete_bucket(
                       ctx, staging, region))
        toolkits = [(region, state["toolkit"]) for region in regions]
        yield (f"toolkit stacks {toolkits}",
               lambda: _delete_stacks_and_wait(ctx, toolkits, min(900.0, left())))
    else:
        # A leftover app stack still needs the toolkit's cfn-exec role to be deleted later.
        yield f"toolkit stacks {state['toolkit']}", lambda: _raise(
            f"staging buckets and toolkit stacks {state['toolkit']} kept: an app stack was not "
            f"deleted")
    yield "bootstrap remnants", lambda: _assert_no_bootstrap_remnants(ctx, state)


def _raise(message: str) -> None:
    """A step that fails with `message`."""
    raise AssertionError(message)


def _assert_no_bootstrap_remnants(ctx, state) -> None:
    """Raise naming whatever bootstrap left behind."""
    remaining = _bootstrap_remnants(ctx, state)
    if remaining:
        raise AssertionError(f"bootstrap remnants still present: {remaining!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
