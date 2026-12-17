"""file-from-another-deployment-group-blocks-install-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "file-from-another-deployment-group-blocks-install-rejected"
GROUP = "error-semantics"
SERVICES = ["codedeploy"]

_DONE = ("Succeeded", "Failed", "Stopped")
_TYPE = "t3.micro"
_HOST_TAG = "sim2real-cd-groups"
_DIR = "/opt/sim2real-cd-groups"
_FILE = _DIR + "/release.txt"


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap):
    """A wait's cap, bounded by the runner's remaining time."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _until(ctx, read, done, cap, what):
    """Poll ``read`` until ``done`` holds on its value; raise naming the last value."""
    deadline = time.monotonic() + _left(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last value {value!r}")
        time.sleep(2)


def _net_delete(fn):
    """Delete one network piece, waiting out a dependency the terminated host still releases."""

    def run_delete():
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 8))

    return run_delete


def _network(ctx, ec2):
    """A VPC with one public subnet in a zone that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone in {ctx.region!r} offers {_TYPE!r}: {sorted(offered)!r}"
    tagged = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagged}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_net_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.77.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tagged}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_net_delete(lambda: ec2.delete_subnet(SubnetId=subnet)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": tagged}])["InternetGateway"][
        "InternetGatewayId"]
    ctx.on_cleanup(_net_delete(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_net_delete(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": tagged}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_net_delete(lambda: ec2.delete_route_table(RouteTableId=table)))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_net_delete(lambda: ec2.disassociate_route_table(AssociationId=assoc)))
    return subnet


def _role(ctx, iam, service, inline):
    """A role ``service`` assumes, carrying one inline policy."""
    name = ctx.unique_name("sim2real-cd-groups-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop():
        for pol in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": inline}))
    return name, arn


def _host_profile(ctx, iam, bucket):
    """An instance profile for SSM plus reading the revisions and the agent installer."""
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role, _ = _role(ctx, iam, "ec2.amazonaws.com", [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*",
                     f"arn:{partition}:s3:::aws-codedeploy-{ctx.region}/*"]}])
    iam.attach_role_policy(RoleName=role,
                           PolicyArn=f"arn:{partition}:iam::aws:policy/AmazonSSMManagedInstanceCore")
    profile = ctx.unique_name("sim2real-cd-groups-prof-")
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": CHECK}])

    def _drop():
        for r in iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]:
            iam.remove_role_from_instance_profile(InstanceProfileName=profile,
                                                  RoleName=r["RoleName"])
        iam.delete_instance_profile(InstanceProfileName=profile)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    return profile


def _launch(ctx, ec2, subnet, profile, host_value):
    """One host that installs and starts the CodeDeploy agent at boot."""
    ami = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
    )["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", ami), f"the AL2023 parameter holds {ami!r}"
    boot = (
        "#!/bin/bash\n"
        "dnf install -y ruby\n"
        f"curl -fsSo /tmp/cd-install https://aws-codedeploy-{ctx.region}.s3.{ctx.region}"
        ".amazonaws.com/latest/install\n"
        "chmod +x /tmp/cd-install && /tmp/cd-install auto\n"
        "systemctl enable --now codedeploy-agent\n"
    )
    deadline = time.monotonic() + _left(ctx, 120.0)
    for attempt in range(10):
        try:
            iid = ec2.run_instances(
                ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
                IamInstanceProfile={"Name": profile}, UserData=boot,
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    {"Key": "sim2real", "Value": CHECK}, {"Key": _HOST_TAG, "Value": host_value}]}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A just-created instance profile is not yet visible to EC2.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("RunInstances kept refusing the new instance profile")

    def _terminate():
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    return iid


def _shell(ctx, ssm, iid, command):
    """Run one shell command on the host through SSM and return its stdout."""
    deadline = time.monotonic() + _left(ctx, 120.0)
    for attempt in range(10):
        try:
            cid = ssm.send_command(InstanceIds=[iid], DocumentName="AWS-RunShellScript",
                                   Parameters={"commands": [command]})["Command"]["CommandId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceId" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError(f"SSM never accepted a command for the host: {command!r}")

    def _read():
        try:
            return ssm.get_command_invocation(CommandId=cid, InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            return {"Status": "Pending"}

    inv = _until(ctx, _read, lambda i: i["Status"] not in ("Pending", "InProgress", "Delayed"),
                 180.0, f"the command {command!r} to finish")
    assert inv["Status"] == "Success", (
        f"{command!r} ended {inv['Status']!r}: {inv.get('StandardErrorContent')!r}"
    )
    return inv.get("StandardOutputContent") or ""


def _host_file(ctx, ssm, iid):
    """The file's content as the host reads it, or '<absent>'."""
    return _shell(ctx, ssm, iid, f"cat {_FILE} 2>/dev/null || printf '<absent>'").strip()


def _agent_ready(ctx, ssm, iid):
    """Wait until SSM reaches the host and its CodeDeploy agent is running."""
    _until(ctx, lambda: [i.get("PingStatus") for i in ssm.describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [iid]}])["InstanceInformationList"]],
        lambda s: s == ["Online"], 600.0, "the host to be online in SSM")
    _until(ctx, lambda: _shell(ctx, ssm, iid,
                               "systemctl is-active codedeploy-agent || true").strip(),
           lambda s: s == "active", 600.0, "the CodeDeploy agent to be active")


def _bundle(marker):
    """A revision installing one file whose content is ``marker``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("appspec.yml", "version: 0.0\nos: linux\nfiles:\n"
                                   f"  - source: release.txt\n    destination: {_DIR}\n")
        zf.writestr("release.txt", marker)
    return buf.getvalue()


def _revision(s3, bucket, key, marker):
    """Upload one bundle and return its S3 revision locator."""
    etag = s3.put_object(Bucket=bucket, Key=key, Body=_bundle(marker))["ETag"].strip('"')
    return {"revisionType": "S3",
            "s3Location": {"bucket": bucket, "key": key, "bundleType": "zip", "eTag": etag}}


def _group(ctx, cd, app, name, role_arn, host_value):
    """CreateDeploymentGroup on the tagged host, retried while the role is not yet assumable."""
    deadline = time.monotonic() + _left(ctx, 120.0)
    for attempt in range(10):
        try:
            return cd.create_deployment_group(
                applicationName=app, deploymentGroupName=name, serviceRoleArn=role_arn,
                deploymentConfigName="CodeDeployDefault.AllAtOnce",
                ec2TagFilters=[{"Key": _HOST_TAG, "Value": host_value, "Type": "KEY_AND_VALUE"}],
            )["deploymentGroupId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("CreateDeploymentGroup kept refusing the new service role")


def _deploy(ctx, cd, app, group, revision):
    """Create a deployment, make cleanup stop it if still running, and wait until it is done."""
    dep = cd.create_deployment(applicationName=app, deploymentGroupName=group,
                               revision=revision)["deploymentId"]
    assert re.fullmatch(r"d-[A-Z0-9]{9}", dep), f"deployment id {dep!r} is not d-XXXXXXXXX"

    def _stop(dep=dep):
        # Deleting a deployment group also deletes its deployments' records.
        try:
            cd.stop_deployment(deploymentId=dep, autoRollbackEnabled=False)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DeploymentDoesNotExistException":
                return
            if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
                raise
        _until(ctx, lambda: cd.get_deployment(deploymentId=dep)["deploymentInfo"]["status"],
               lambda s: s in _DONE, 300.0, "the deployment to finish at cleanup")

    ctx.on_cleanup(_stop)
    info = _until(ctx, lambda: cd.get_deployment(deploymentId=dep)["deploymentInfo"],
                  lambda i: i["status"] in _DONE, 600.0, f"deployment to {group} to finish")
    return dep, info


def _install_event(cd, dep, iid):
    """The target's lifecycle events by name."""
    target = cd.get_deployment_target(deploymentId=dep, targetId=iid)["deploymentTarget"]
    events = target["instanceTarget"]["lifecycleEvents"]
    return {e["lifecycleEventName"]: e for e in events}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "dp:api", "plane:data")
def run(ctx) -> None:
    """A file installed by one deployment group fails Install for a revision from another group or
    from a re-created group of the same name, and leaves the host's file as it was, while the
    group that installed the file replaces it. Overall status is Succeeded or Failed accordingly.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/troubleshooting-deployments.html
    """
    cd = ctx.client("codedeploy")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cd-groups-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)

    def _drop_bucket():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop_bucket, "NoSuchBucket"))
    first, second = ctx.unique_name("first-"), ctx.unique_name("second-")
    rev_first = _revision(s3, bucket, "first.zip", first)
    rev_second = _revision(s3, bucket, "second.zip", second)

    subnet = _network(ctx, ec2)
    profile = _host_profile(ctx, iam, bucket)
    _, deploy_role = _role(ctx, iam, "codedeploy.amazonaws.com", [{
        "Effect": "Allow", "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                                      "tag:GetResources"], "Resource": "*"}])
    host_value = ctx.unique_name("host-")
    iid = _launch(ctx, ec2, subnet, profile, host_value)
    _agent_ready(ctx, ssm, iid)

    app = ctx.unique_name("sim2real-cd-groups-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: cd.delete_application(applicationName=app))
    owner, other = ctx.unique_name("sim2real-cd-owner-"), ctx.unique_name("sim2real-cd-other-")
    owner_id = _group(ctx, cd, app, owner, deploy_role, host_value)
    _group(ctx, cd, app, other, deploy_role, host_value)

    conflict = ("UnknownError",
                f"The deployment failed because a specified file already exists at this location: "
                f"{_FILE}")
    health = ("HEALTH_CONSTRAINTS",
              "The overall deployment failed because too many individual instances failed "
              "deployment, too few healthy instances are available for deployment, or some "
              "instances in your deployment group are experiencing problems.")

    def _refused(dep, info, leg):
        err = info.get("errorInformation") or {}
        got = (info["status"], err.get("code"), err.get("message"))
        assert got == ("Failed",) + health, f"{leg}: the deployment ended {got!r}"
        install = _install_event(cd, dep, iid)["Install"]
        diag = install.get("diagnostics") or {}
        got = (install["status"], diag.get("errorCode"), diag.get("message"))
        assert got == ("Failed",) + conflict, f"{leg}: the Install event reads {got!r}"

    # The owning group installs the file.
    _, info = _deploy(ctx, cd, app, owner, rev_first)
    assert info["status"] == "Succeeded", (
        f"the first deployment ended {info['status']!r}: {info.get('errorInformation')!r}"
    )
    on_host = _host_file(ctx, ssm, iid)
    assert on_host == first, f"after the first deployment the file reads {on_host!r}"

    # Another group's revision with the same file is refused and the file is untouched.
    dep, info = _deploy(ctx, cd, app, other, rev_second)
    _refused(dep, info, "another deployment group")
    on_host = _host_file(ctx, ssm, iid)
    assert on_host == first, f"after the refused deployment the file reads {on_host!r}"

    # The group that installed the file removes it first, so the same revision succeeds there.
    _, info = _deploy(ctx, cd, app, owner, rev_second)
    assert info["status"] == "Succeeded", (
        f"the owning group's deployment ended {info['status']!r}: {info.get('errorInformation')!r}"
    )
    on_host = _host_file(ctx, ssm, iid)
    assert on_host == second, f"after the owning group's deployment the file reads {on_host!r}"

    # A re-created group of the same name has a new id, so redeploying the same revision fails.
    cd.delete_deployment_group(applicationName=app, deploymentGroupName=owner)
    new_id = _group(ctx, cd, app, owner, deploy_role, host_value)
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", new_id), (
        f"the re-created group's id {new_id!r} is not a UUID"
    )
    assert new_id != owner_id, "the re-created deployment group kept the deleted group's id"
    dep, info = _deploy(ctx, cd, app, owner, rev_second)
    _refused(dep, info, "the re-created deployment group")
    on_host = _host_file(ctx, ssm, iid)
    assert on_host == second, f"after the re-created group's refusal the file reads {on_host!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
