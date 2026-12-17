"""appspec-without-files-removes-files-the-previous-deployment-installed."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appspec-without-files-removes-files-the-previous-deployment-installed"
GROUP = "lifecycle"
SERVICES = ["codedeploy"]

DONE = ("Succeeded", "Failed", "Stopped")
HOST_TYPE = "t3.micro"
NET_CIDR = "10.191.0.0/16"
HOST_CIDR = "10.191.4.0/24"
SELECT_KEY = "sim2real-cdclean-host"
ABSENT = "<absent>"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A redeploy whose AppSpec copies no files removes every file the previous successful
    deployment installed on the host, and keeps a file that deployment's hook wrote itself.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployments-rollback-and-redeploy.html
    """
    cd = ctx.client("codedeploy")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")

    stamp = ctx.unique_name("")[-10:].lower()
    target_dir = f"/opt/sim2real-cdclean/{stamp}"
    installed_text = f"installed by the first revision {stamp}"
    hook_text = f"written by the hook of the first revision {stamp}"

    bucket = _bucket(ctx, s3)
    first_spec = (
        "version: 0.0\nos: linux\nfiles:\n"
        f"  - source: shipped.txt\n    destination: {target_dir}\n"
        "hooks:\n  AfterInstall:\n"
        "    - location: write_extra.sh\n      timeout: 60\n      runas: root\n"
    )
    first = _zip({
        "appspec.yml": first_spec,
        "shipped.txt": installed_text,
        "write_extra.sh": f"#!/bin/bash\nset -e\nprintf '%s' '{hook_text}' > {target_dir}/hook.txt\n",
    })
    second = _zip({"appspec.yml": "version: 0.0\nos: linux\n"})
    s3.put_object(Bucket=bucket, Key="first.zip", Body=first)
    s3.put_object(Bucket=bucket, Key="second.zip", Body=second)

    profile = _host_profile(ctx, bucket)
    subnet = _public_subnet(ctx, ec2)
    selector = ctx.unique_name("cdclean-")
    host = _launch_host(ctx, ec2, subnet, profile, selector)
    _await_agent(ctx, ssm, host)
    _await_tag_index(ctx, host, selector)

    app = ctx.unique_name("sim2real-cdclean-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = _group(ctx, cd, app, selector)

    first_id, first_info = _deploy(ctx, cd, app, group, bucket, "first.zip")
    assert first_info.get("status") == "Succeeded", (
        f"the first deployment ended {first_info.get('status')!r}: "
        f"{_host_events(cd, first_id, host)!r}"
    )
    before = _files_on_host(ctx, ssm, host, target_dir)
    assert before == {"shipped.txt": installed_text, "hook.txt": hook_text}, (
        f"after the first deployment the host directory must hold the copied file and the "
        f"hook's file, read {before!r}"
    )

    second_id, second_info = _deploy(ctx, cd, app, group, bucket, "second.zip")
    assert second_info.get("status") == "Succeeded", (
        f"the deployment with no files section ended {second_info.get('status')!r}: "
        f"{_host_events(cd, second_id, host)!r}"
    )
    after = _files_on_host(ctx, ssm, host, target_dir)
    assert after.get("shipped.txt") == ABSENT, (
        f"a deployment that copies no files must remove the file the previous one installed; "
        f"the host still reads {after.get('shipped.txt')!r}"
    )
    assert after.get("hook.txt") == hook_text, (
        f"only files the agent installed are removed: the hook-written file must stay, "
        f"read {after.get('hook.txt')!r}"
    )

    events = {name: status for name, status, _ in _host_events(cd, second_id, host)}
    assert events.get("Install") == "Succeeded", (
        f"the second deployment's Install event on the host reads {events!r}"
    )


def _host_events(cd, dep_id, host):
    """(event, status, diagnostics message) for each lifecycle event of the host's target."""
    targets, token = [], None
    while True:
        page = cd.list_deployment_targets(deploymentId=dep_id,
                                          **({"nextToken": token} if token else {}))
        targets.extend(page.get("targetIds") or [])
        token = page.get("nextToken")
        if not token:
            break
    if host not in targets:
        info = cd.get_deployment(deploymentId=dep_id)["deploymentInfo"]
        return [("<host not a target>", info.get("status"),
                 f"targets {targets!r}, error {info.get('errorInformation')!r}, "
                 f"overview {info.get('deploymentOverview')!r}")]
    target = cd.get_deployment_target(deploymentId=dep_id, targetId=host)["deploymentTarget"]
    return [(e.get("lifecycleEventName"), e.get("status"),
             (e.get("diagnostics") or {}).get("message"))
            for e in (target.get("instanceTarget") or {}).get("lifecycleEvents", [])]


def _files_on_host(ctx, ssm, host, directory) -> dict:
    """The contents of the two files in ``directory`` on the host, ABSENT where missing."""
    script = (
        f"for f in shipped.txt hook.txt; do if [ -f {directory}/$f ]; then "
        f"printf '%s=%s\\n' \"$f\" \"$(cat {directory}/$f)\"; "
        f"else printf '%s={ABSENT}\\n' \"$f\"; fi; done"
    )
    out = _shell(ctx, ssm, host, script)
    found = {}
    for line in out.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            found[name] = value
    return found


def _deploy(ctx, cd, app, group, bucket, key):
    """Deploy one zip revision, register its stop, and poll to a terminal status."""
    dep_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "S3",
                  "s3Location": {"bucket": bucket, "key": key, "bundleType": "zip"}},
    )["deploymentId"]
    assert dep_id.startswith("d-"), f"deployment id {dep_id!r} lacks the d- prefix"
    ctx.on_cleanup(lambda d=dep_id: _settle_deployment(cd, d))
    info = _until(lambda: cd.get_deployment(deploymentId=dep_id)["deploymentInfo"],
                  lambda i: i.get("status") in DONE, _cap(ctx, 600))
    return dep_id, info


def _settle_deployment(cd, dep_id):
    """Stop a deployment that is still running, then wait for a terminal status."""
    status = cd.get_deployment(deploymentId=dep_id)["deploymentInfo"].get("status")
    if status not in DONE:
        try:
            cd.stop_deployment(deploymentId=dep_id, autoRollbackEnabled=False)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
                raise
    _until(lambda: cd.get_deployment(deploymentId=dep_id)["deploymentInfo"],
           lambda i: i.get("status") in DONE, 240)


def _group(ctx, cd, app, selector):
    """An in-place group selecting the one host by its tag; retried while its role propagates."""
    role = _deployer_role(ctx)
    name = ctx.unique_name("sim2real-cdclean-dg-")
    for attempt in range(8):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=name, serviceRoleArn=role,
                deploymentConfigName="CodeDeployDefault.AllAtOnce",
                deploymentStyle={"deploymentType": "IN_PLACE",
                                 "deploymentOption": "WITHOUT_TRAFFIC_CONTROL"},
                ec2TagFilters=[{"Key": SELECT_KEY, "Value": selector, "Type": "KEY_AND_VALUE"}],
                tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException"))
    return name


def _role(ctx, prefix, service, actions_by_policy):
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        "a role created with no path has the ARN of its own name under this account's root path"
    )
    for policy_name, statements in actions_by_policy.items():
        iam.put_role_policy(RoleName=name, PolicyName=policy_name, PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda p=policy_name: iam.delete_role_policy(RoleName=name, PolicyName=p),
            "NoSuchEntity"))
    return name, arn


def _deployer_role(ctx):
    """The CodeDeploy service role: the reads that resolve a tag filter to instances."""
    _, arn = _role(ctx, "sim2real-cdclean-deployer-", "codedeploy.amazonaws.com", {
        "resolve-hosts": [{"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "tag:GetResources",
            "autoscaling:DescribeAutoScalingGroups"]}]})
    return arn


def _host_profile(ctx, bucket):
    """The host's instance profile: the Systems Manager agent's calls and the revision reads."""
    iam = ctx.client("iam")
    role_name, _ = _role(ctx, "sim2real-cdclean-host-", "ec2.amazonaws.com", {
        "systems-manager": [{"Effect": "Allow", "Resource": "*", "Action": [
            "ssm:UpdateInstanceInformation", "ssm:ListInstanceAssociations",
            "ssm:ListAssociations", "ssm:DescribeAssociation", "ssm:GetDocument",
            "ssm:DescribeDocument", "ssm:UpdateInstanceAssociationStatus",
            "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
            "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel",
            "ec2messages:AcknowledgeMessage", "ec2messages:DeleteMessage",
            "ec2messages:FailMessage", "ec2messages:GetEndpoint", "ec2messages:GetMessages",
            "ec2messages:SendReply"]}],
        "revision-reads": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::aws-codedeploy-{ctx.region}/*"}],
    })
    profile = ctx.unique_name("sim2real-cdclean-prof-")
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role_name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role_name), "NoSuchEntity"))
    return profile


def _public_subnet(ctx, ec2):
    """A fresh VPC with one subnet routed to an internet gateway, for the agent's outbound polls."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [HOST_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone in {ctx.region!r} offers {HOST_TYPE!r}: {sorted(offered)!r}"
    labels = [{"Key": "sim2real", "Value": CHECK},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-cdclean-net-")}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": labels}]

    vpc = ec2.create_vpc(CidrBlock=NET_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_patient(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=HOST_CIDR, AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_patient(lambda: ec2.delete_subnet(SubnetId=subnet)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    gateway = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_patient(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway)))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(_patient(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)))
    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_patient(lambda: ec2.delete_route_table(RouteTableId=table)))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_patient(lambda: ec2.disassociate_route_table(AssociationId=link)))
    return subnet


def _patient(delete):
    """A network delete that waits while a terminated host still holds its interface."""

    def attempt() -> None:
        for n in range(10):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                    return
                if code != "DependencyViolation" or n == 9:
                    raise
                time.sleep(min(2 ** n, 20))

    return attempt


def _launch_host(ctx, ec2, subnet, profile, selector):
    """One Amazon Linux 2023 host that installs and starts the CodeDeploy agent at boot."""
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
    )["Parameter"]["Value"]
    assert image.startswith("ami-"), f"the public AMI parameter returned {image!r}"
    boot = (
        "#!/bin/bash\n"
        "dnf install -y ruby\n"
        f"curl -fsSL -o /tmp/cd-install https://aws-codedeploy-{ctx.region}.s3."
        f"{ctx.region}.amazonaws.com/latest/install\n"
        "chmod +x /tmp/cd-install && /tmp/cd-install auto\n"
        "systemctl enable --now codedeploy-agent\n"
    )
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": SELECT_KEY, "Value": selector},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-cdclean-host-")}]
    for n in range(8):
        try:
            host = ec2.run_instances(
                ImageId=image, InstanceType=HOST_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet, IamInstanceProfile={"Name": profile}, UserData=boot,
                TagSpecifications=[{"ResourceType": "instance", "Tags": labels},
                                   {"ResourceType": "volume", "Tags": labels}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is not visible to EC2 at once.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or n == 7:
                raise
            time.sleep(min(2 ** n, 16))

    def terminate() -> None:
        try:
            ec2.terminate_instances(InstanceIds=[host])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[host], WaiterConfig={"Delay": 2, "MaxAttempts": 200})

    ctx.on_cleanup(terminate)
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", host), (
        f"an instance id is i- and 8 to 17 hex digits, got {len(host)} character(s)"
    )
    return host


def _await_agent(ctx, ssm, host):
    """Wait until Systems Manager reaches the host and the CodeDeploy agent unit is active."""
    online = _until(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [host]}])["InstanceInformationList"],
        lambda infos: bool(infos) and infos[0].get("PingStatus") == "Online", _cap(ctx, 480))
    assert online and online[0].get("PingStatus") == "Online", (
        f"the host never reported Online to Systems Manager: {online!r}"
    )
    # One command that waits on the host, rather than one command per poll.
    state = _shell(ctx, ssm, host,
                   "for i in $(seq 1 100); do systemctl is-active --quiet codedeploy-agent "
                   "&& echo active && exit 0; sleep 5; done; systemctl is-active codedeploy-agent "
                   "|| true", wait_s=540)
    assert state.strip() == "active", f"the CodeDeploy agent unit reports {state.strip()!r}"


def _await_tag_index(ctx, host, selector):
    """Wait until the tag index resolves the group's tag filter to the host, as deployments do."""
    tagging = ctx.client("resourcegroupstaggingapi")

    def matches():
        arns = []
        for page in tagging.get_paginator("get_resources").paginate(
                ResourceTypeFilters=["ec2:instance"],
                TagFilters=[{"Key": SELECT_KEY, "Values": [selector]}]):
            arns.extend(m["ResourceARN"] for m in page.get("ResourceTagMappingList") or [])
        return arns

    found = _until(matches, lambda arns: any(a.endswith(f"/{host}") for a in arns),
                   _cap(ctx, 180))
    assert any(a.endswith(f"/{host}") for a in found), f"the tag index lists {found!r}"


def _shell(ctx, ssm, host, script, wait_s=180) -> str:
    """Run one shell script on the host and return its stdout; a failed run raises."""
    for n in range(8):
        try:
            command = ssm.send_command(InstanceIds=[host], DocumentName="AWS-RunShellScript",
                                       Parameters={"commands": [script]})["Command"]["CommandId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceId" or n == 7:
                raise
            time.sleep(min(2 ** n, 16))

    def read():
        try:
            return ssm.get_command_invocation(CommandId=command, InstanceId=host)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            return {}

    result = _until(read, lambda r: r.get("Status") in ("Success", "Failed", "Cancelled",
                                                          "TimedOut"), _cap(ctx, wait_s))
    assert result.get("Status") == "Success", (
        f"the host script ended {result.get('Status')!r}: "
        f"{result.get('StandardErrorContent')!r}"
    )
    return result.get("StandardOutputContent") or ""


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-cdclean-rev-").lower()
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **config)

    def empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for item in page.get("Contents") or []:
                    s3.delete_object(Bucket=name, Key=item["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _zip(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for path, text in members.items():
            entry = zipfile.ZipInfo(path)
            entry.external_attr = (0o755 if path.endswith(".sh") else 0o644) << 16
            archive.writestr(entry, text)
    return buf.getvalue()


def _cap(ctx, seconds):
    """A wait's deadline in seconds, kept inside the runner's remaining time."""
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 30.0))


def _until(read, done, timeout_s):
    """Read until ``done`` holds; raise with the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not reached within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
