"""asgssh-run-instances-with-unresolvable-profile-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-run-instances-with-unresolvable-profile-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2", "iam"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances from a launch template naming a missing instance profile is refused, resolved
    at LAUNCH rather than at template creation, and leaves no instance under the template's tag;
    the control is the identical launch, with a real profile, passing DryRun validation.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    est = _private_estate(ctx, ec2)
    ami = _al2023_ami(ec2)
    ghost = ctx.unique_name("sim2real-asgssh-noprofile-")
    marker = ctx.unique_name("sim2real-asgssh-run-")
    data = _instance_data(ami, est["subnet"], est["sg"], profile=ghost)
    data["TagSpecifications"][0]["Tags"].append({"Key": "Run", "Value": marker})
    bad_lt = _launch_template(ctx, ec2, data)

    got = _error(lambda: ec2.run_instances(
        LaunchTemplate={"LaunchTemplateId": bad_lt, "Version": "1"}, MinCount=1, MaxCount=1))
    want = ("InvalidParameterValue",
            f"Value ({ghost}) for parameter iamInstanceProfile.name is invalid. "
            f"Invalid IAM Instance Profile name")
    assert got == want, (
        f"launching with the missing profile {ghost!r} must be refused with the exact "
        f"error AWS documents for an unresolvable profile name; got {got!r}, wanted {want!r}")
    launched = ec2.describe_instances(Filters=[{"Name": "tag:Run", "Values": [marker]}])["Reservations"]
    assert launched == [], f"the refused launch must leave no instance; found {launched!r}"

    # Positive control: a real profile in an otherwise identical template passes validation.
    profile = _profile(ctx, iam, _role(ctx, iam, ssm_core=True))
    good_lt = _launch_template(ctx, ec2, _instance_data(ami, est["subnet"], est["sg"],
                                                        profile=profile))
    assert _run_from_template(ctx, ec2, good_lt, dry_run=True) == "", (
        "the dry run with a real profile should answer DryRunOperation")


def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    """Poll probe() until predicate(result); return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-subnet-")
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                                     f"network acl {acl_id}"))
    return acl_id


def _ssh_fault_entries(ec2, acl_id: str, deny_rule: int = 50) -> None:
    """The scenario's NACL: deny inbound tcp/22 at `deny_rule`, allow all at 100, allow all out."""
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=deny_rule, Protocol="6",
                                 RuleAction="deny", Egress=False, CidrBlock="0.0.0.0/0",
                                 PortRange={"From": 22, "To": 22})
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=False, CidrBlock="0.0.0.0/0")
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=True, CidrBlock="0.0.0.0/0")


def _default_acl(ec2, vpc: str) -> dict:
    acls = ec2.describe_network_acls(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                              {"Name": "default", "Values": ["true"]}])["NetworkAcls"]
    assert len(acls) == 1, f"a VPC has exactly one default network ACL; {vpc} reports {acls!r}"
    return acls[0]


def _associate(ctx, ec2, vpc: str, subnet: str, acl_id: str) -> str:
    """Move `subnet` onto `acl_id` (what CDK's NetworkAcl subnetSelection does); return the new id.

    The cleanup moves it back to the default ACL BY THE NEW ASSOCIATION ID, so the custom ACL is
    deletable — an ACL with an association refuses DeleteNetworkAcl with DependencyViolation, and
    the association.subnet-id filter is eventually consistent, so it is no handle for a teardown.
    """
    default_id = _default_acl(ec2, vpc)["NetworkAclId"]
    old = _subnet_association(ec2, default_id, subnet)
    new = ec2.replace_network_acl_association(AssociationId=old,
                                              NetworkAclId=acl_id)["NewAssociationId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id),
        f"subnet {subnet} back onto the default ACL"))
    return new


def _subnet_association(ec2, acl_id: str, subnet: str) -> str:
    """The association id tying `subnet` to `acl_id`, read off the ACL itself (not the filter)."""
    acl = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    ids = [a["NetworkAclAssociationId"] for a in acl["Associations"] if a["SubnetId"] == subnet]
    assert len(ids) == 1, f"{subnet} should have exactly one association on {acl_id}; got {ids!r}"
    return ids[0]


def _sg(ctx, ec2, vpc: str, ssh_from: str | None = None) -> str:
    """A security group with no ingress, or with tcp/22 from `ssh_from` only (never 0.0.0.0/0)."""
    name = ctx.unique_name("sim2real-asgssh-sg-")
    sg = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="sim2real asgssh",
                                   TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                     f"security group {sg}"))
    if ssh_from:
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": ssh_from}]}])
    return sg


def _al2023_ami(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 AMI in this region (what CDK's latestAmazonLinux2023
    resolves to), found by describe_images rather than pinned: AMI ids are per region and age out."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, "describe_images found no Amazon-owned AL2023 x86_64 AMI in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _launch_template(ctx, ec2, data: dict) -> str:
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=data,
        TagSpecifications=_tagspec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}"))
    return lt_id


def _instance_data(ami: str, subnet: str, sg: str, *, profile: str | None = None,
                   public: bool = False) -> dict:
    """The launch template's shape: t3.micro, IMDSv2, ONE interface in `subnet`, NO key."""
    nic = {"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg], "DeleteOnTermination": True}
    if public:
        nic["AssociatePublicIpAddress"] = True
    data = {"InstanceType": "t3.micro", "ImageId": ami,
            "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": 2,
                                "HttpEndpoint": "enabled"},
            "NetworkInterfaces": [nic],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": "asgssh"}, {"Key": "InstanceGroupName",
                                                         "Value": "quartzgroup1"}]}]}
    if profile:
        data["IamInstanceProfile"] = {"Name": profile}
    return data


def _instance(ec2, iid: str) -> dict:
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _instance_state(ec2, iid: str) -> str:
    """The instance's state name, or "unknown" while a fresh id is not yet describable (EC2 is
    eventually consistent right after RunInstances)."""
    try:
        return _instance(ec2, iid)["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "unknown"
        raise


def _private_estate(ctx, ec2) -> dict:
    """The carved sagemaker_yhxcakof0 network: a VPC with one private subnet (no internet gateway,
    no public IP on launch) behind an ACL denying inbound tcp/22 at rule 50, and a security group
    allowing tcp/22 from the VPC CIDR only. No NAT gateway — nothing here needs egress."""
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", _usable_az(ec2))
    acl = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl)
    _associate(ctx, ec2, vpc, subnet, acl)
    sg = _sg(ctx, ec2, vpc, ssh_from="10.80.0.0/16")
    return {"vpc": vpc, "subnet": subnet, "acl": acl, "sg": sg}


_EC2_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


_SSM_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _role(ctx, iam, *, ssm_core: bool) -> str:
    """An EC2-assumable role, optionally with AmazonSSMManagedInstanceCore attached."""
    name = ctx.unique_name("sim2real-asgssh-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
                    Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    if ssm_core:
        iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE)
        ctx.on_cleanup(lambda: _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE),
            f"policy attachment on {name}"))
    return name


def _profile(ctx, iam, role: str | None) -> str:
    """An instance profile holding `role` (or empty); the role is removed before the delete."""
    name = ctx.unique_name("sim2real-asgssh-profile-")
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                                     f"instance profile {name}"))
    if role:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
        ctx.on_cleanup(lambda: _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role),
            f"role {role} in profile {name}"))
    return name


def _run_from_template(ctx, ec2, lt_id: str, *, dry_run: bool = False) -> str:
    """RunInstances from the template, terminated (and waited out) in cleanup.

    A fresh instance profile is refused as an invalid name for a few seconds after creation, so the
    launch retries exactly that refusal, bounded. Returns the instance id ("" for a dry run).
    """
    deadline = time.monotonic() + 120.0
    while True:
        try:
            resp = ec2.run_instances(LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
                                     MinCount=1, MaxCount=1, DryRun=dry_run)
            break
        except ClientError as exc:
            if dry_run and exc.response["Error"]["Code"] == "DryRunOperation":
                return ""
            fresh = "Invalid IAM Instance Profile" in str(exc)
            if not fresh or time.monotonic() > deadline:
                raise
            time.sleep(5.0)
    iid = resp["Instances"][0]["InstanceId"]

    def _gone() -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        # Not the instance_terminated waiter: it treats "pending" as a terminal FAILURE, so a
        # check that fails early (instance still pending) would report a leak that is not one.
        _poll(lambda: _instance_state(ec2, iid), lambda s: s == "terminated",
              timeout_s=480.0, interval_s=10.0, description=f"{iid} terminated")

    ctx.on_cleanup(lambda: _teardown(_gone, f"instance {iid}", timeout_s=30.0))
    return iid

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
