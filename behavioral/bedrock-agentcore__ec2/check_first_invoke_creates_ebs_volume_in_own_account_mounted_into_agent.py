"""first-invoke-creates-ebs-volume-in-own-account-mounted-into-agent."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "first-invoke-creates-ebs-volume-in-own-account-mounted-into-agent"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore", "ec2"]

_HOST_TYPE = "m5.large"
_SIZE_GIB = 4
_VOLUME = "workspace"
_MOUNT = "/mnt/workspace"
_PROVIDER_KEY = "bedrock-agentcore:capacity-provider-id"

# The agent writes the payload's text under the mount and reports what the mount looks like.
_AGENT_SOURCE = """\
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

MOUNT = "/mnt/workspace"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "Healthy"}')

    def _payload(self):
        if self.headers.get("Content-Length"):
            return self.rfile.read(int(self.headers["Content-Length"]))
        chunks = []
        while "chunked" in (self.headers.get("Transfer-Encoding") or ""):
            size = int(self.rfile.readline().strip().split(b";")[0], 16)
            if size == 0:
                self.rfile.readline()
                break
            chunks.append(self.rfile.read(size))
            self.rfile.readline()
        return b"".join(chunks)

    def do_POST(self):
        body = json.loads(self._payload() or b"{}")
        try:
            path = os.path.join(MOUNT, "note.txt")
            if "text" in body:
                with open(path, "w") as fh:
                    fh.write(body["text"])
            stat = os.statvfs(MOUNT)
            with open(path) as fh:
                kept = fh.read()
            report = {
                "mounted": os.path.ismount(MOUNT),
                "total_bytes": stat.f_blocks * stat.f_frsize,
                "text": kept,
            }
        except OSError as exc:
            report = {"error": repr(exc), "keys": sorted(body)}
        answer = json.dumps(report).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""


def _own_tag(kind):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _cap(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 20.0))


def _settle(ctx, probe, ready, seconds, label):
    """probe() until ready(result); backs off from 1 s, raises with the last result on timeout."""
    stop = time.monotonic() + _cap(ctx, seconds)
    pause = 1.0
    while True:
        result = probe()
        if ready(result):
            return result
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached; last read {result!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _guard(undo, *absent_codes):
    """Run undo(); only the resource's own not-found codes are taken as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _missing(read, absent_code):
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == absent_code:
            return True
        raise
    return False


def _patient_delete(delete):
    """Delete a network member, backing off while released interfaces still hold it."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _build_network(ctx, ec2):
    """VPC, a subnet in a zone offering the host type, an S3 gateway route and a group."""
    offering = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_HOST_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        zone["ZoneName"]
        for zone in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if zone["ZoneName"] in offering
    )
    assert zones, f"no available zone offers {_HOST_TYPE}: {sorted(offering)!r}"
    vpc = ec2.create_vpc(CidrBlock="10.163.0.0/16", TagSpecifications=_own_tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _patient_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.163.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_own_tag("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _patient_delete(lambda: ec2.delete_subnet(SubnetId=subnet)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"subnet id shape: {len(subnet)} chars"
    tables = ec2.describe_route_tables(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "association.main", "Values": ["true"]},
        ]
    )["RouteTables"]
    assert len(tables) == 1, f"the VPC has {len(tables)} main route tables"
    # The host has no internet route; the runtime fetches the code zip from S3 through this.
    gateway = ec2.create_vpc_endpoint(
        VpcId=vpc, VpcEndpointType="Gateway", ServiceName=f"com.amazonaws.{ctx.region}.s3",
        RouteTableIds=[tables[0]["RouteTableId"]], TagSpecifications=_own_tag("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(
        _guard(
            lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[gateway]),
            "InvalidVpcEndpointId.NotFound",
        )
    )
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-acvol"), Description="sim2real agent host",
        VpcId=vpc, TagSpecifications=_own_tag("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _patient_delete(lambda: ec2.delete_security_group(GroupId=group)))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"group id shape: {len(group)} chars"
    return subnet, group, zones[0]


def _trust_doc(ctx):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    })


def _operator_doc():
    """What AgentCore needs to run a provider's hosts, their interfaces and their volumes."""
    owned = {"Null": {"aws:RequestTag/bedrock-agentcore:capacity-provider-id": "false"}}
    managed = {"StringEquals": {"ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"}}
    groups = "arn:aws:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/agentcore-managed-instances-*"
    rules = "arn:aws:events:*:*:rule/agentcore-lifecycle-events-*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": [
                "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
                "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVolumes",
                "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeNetworkInterfaces",
                "autoscaling:DescribeAutoScalingInstances", "autoscaling:DescribeAutoScalingGroups"]},
            {"Effect": "Allow", "Action": "events:DescribeRule", "Resource": rules},
            {"Effect": "Allow", "Action": ["events:PutRule", "events:PutTargets", "events:RemoveTargets"],
             "Resource": rules,
             "Condition": {"StringEquals": {"events:ManagedBy": "bedrock-agentcore.amazonaws.com"}}},
            {"Effect": "Allow", "Action": ["ec2:CreateVolume", "ec2:CreateLaunchTemplate"],
             "Resource": ["arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:launch-template/*"],
             "Condition": owned},
            {"Effect": "Allow", "Action": [
                "ec2:AttachVolume", "ec2:AttachNetworkInterface",
                "ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
             "Resource": ["arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:instance/*",
                          "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:launch-template/*"],
             "Condition": managed},
            {"Effect": "Allow", "Action": "autoscaling:CreateAutoScalingGroup", "Resource": groups,
             "Condition": owned},
            {"Effect": "Allow", "Resource": groups, "Action": [
                "autoscaling:UpdateAutoScalingGroup", "autoscaling:PutLifecycleHook",
                "autoscaling:CompleteLifecycleAction", "autoscaling:LaunchInstances"],
             "Condition": {"Null": {"aws:ResourceTag/bedrock-agentcore:capacity-provider-id": "false"}}},
            {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface", "ec2:CreateFleet"],
             "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
            {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateFleet"],
             "Resource": "arn:aws:ec2:*:*:image/*",
             "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
            {"Effect": "Allow", "Action": "ec2:CreateFleet", "Resource": "arn:aws:ec2:*:*:fleet/*"},
            {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateFleet"],
             "Resource": "arn:aws:ec2:*:*:launch-template/*",
             "Condition": {"Null": {"aws:ResourceTag/bedrock-agentcore:capacity-provider-id": "false"}}},
            {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateFleet"],
             "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                          "arn:aws:ec2:*:*:volume/*"],
             "Condition": owned},
            {"Effect": "Allow", "Action": "ec2:CreateTags",
             "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:instance/*",
                          "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:volume/*",
                          "arn:aws:ec2:*:*:launch-template/*"],
             "Condition": {"StringEquals": {"ec2:CreateAction": [
                 "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume",
                 "CreateNetworkInterface"]}}},
            {"Effect": "Allow", "Action": "ec2:CreateTags",
             "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:instance/*",
                          "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:volume/*",
                          "arn:aws:ec2:*:*:launch-template/*"],
             "Condition": {**managed, "ForAllValues:StringLike": {"aws:TagKeys": "bedrock-agentcore:*"}}},
            {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole",
             "Resource": "arn:aws:iam::*:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"},
            {"Effect": "Allow", "Action": "iam:PassRole",
             "Resource": ["arn:aws:iam::*:role/AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*",
                          "arn:aws:iam::*:role/service-role/AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*"],
             "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
        ],
    }


def _make_role(ctx, iam, label, document):
    """A role AgentCore may assume, holding one inline policy; returns its ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust_doc(ctx),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(
        _guard(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity")
    )
    return arn


def _upload_agent(ctx, s3):
    """A private bucket holding the agent zip; returns (bucket, key)."""
    bucket = ctx.unique_name("sim2real-xsvc-acvol").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _AGENT_SOURCE)
    s3.put_object(Bucket=bucket, Key="bundle/agent.zip", Body=blob.getvalue())
    return bucket, "bundle/agent.zip"


def _drop_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for item in listed:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _retry_new_role(create):
    """create(); a role made moments ago is refused with ValidationException until IAM settles."""
    pause = 2.0
    for attempt in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _make_provider(ctx, control, operator_arn, subnet, group):
    """A READY Instances provider declaring one EBS volume; returns (id, arn)."""
    name = "sim2real_vol_" + uuid.uuid4().hex[:20]
    made = _retry_new_role(lambda: control.create_capacity_provider(
        name=name,
        permissionsConfiguration={"capacityProviderOperatorRoleArn": operator_arn},
        computeConfiguration={"ec2Configuration": {
            "launchTemplateSource": {"launchParameters": {
                "operatingSystem": "LINUX_X86_64",
                "instanceRequirements": {"allowedInstanceTypes": [_HOST_TYPE]},
            }},
            "vpcConfiguration": {"subnets": [subnet], "securityGroups": [group]},
            "volumes": [{"ebsConfiguration": {
                "name": _VOLUME, "sizeGiB": _SIZE_GIB, "volumeType": "gp3"}}],
            "lifecycleConfiguration": {"maxLifetime": 3600},
        }},
        tags={"sim2real": CHECK},
    ))
    provider_id = made["capacityProviderId"]
    ctx.on_cleanup(lambda: _remove_provider(ctx, control, provider_id))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", provider_id), (
        f"provider id is not {name!r} plus a 10-character suffix ({len(provider_id)} chars)"
    )
    ready = _settle(
        ctx, lambda: control.get_capacity_provider(capacityProviderId=provider_id),
        lambda got: got["status"] != "CREATING", 300.0, "provider create",
    )
    assert ready["status"] == "READY", f"provider ended {ready['status']!r}"
    return provider_id, made["capacityProviderArn"]


def _make_runtime(ctx, control, bucket, key, role_arn, provider_arn):
    """A READY code-zip runtime on the provider mounting the volume; returns its ARN."""
    name = "sim2real_vol_" + uuid.uuid4().hex[:20]
    made = _retry_new_role(lambda: control.create_agent_runtime(
        agentRuntimeName=name,
        agentRuntimeArtifact={"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_13",
            "entryPoint": ["main.py"],
        }},
        roleArn=role_arn,
        capacityProviderConfiguration={"capacityProviderArn": provider_arn},
        filesystemConfigurations=[
            {"capacityProviderVolume": {"volumeName": _VOLUME, "mountPath": _MOUNT}}
        ],
        protocolConfiguration={"serverProtocol": "HTTP"},
        # A runtime's session lifetime may not exceed the provider's instance lifetime.
        lifecycleConfiguration={"idleRuntimeSessionTimeout": 600, "maxLifetime": 1800},
        tags={"sim2real": CHECK},
    ))
    runtime_id = made["agentRuntimeId"]
    logs = ctx.client("logs")
    ctx.on_cleanup(
        lambda: _reap_logs(ctx, logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT")
    )
    ctx.on_cleanup(lambda: _remove_runtime(ctx, control, runtime_id))
    arn = made["agentRuntimeArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:runtime/{re.escape(runtime_id)}",
        arn,
    ), f"runtime ARN shape: {len(arn)} chars"
    ready = _settle(
        ctx, lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
        lambda got: got["status"] not in ("CREATING", "UPDATING"), 900.0, "runtime create",
    )
    assert ready["status"] == "READY", f"runtime ended {ready['status']!r}: {ready.get('failureReason')!r}"
    return arn


def _reap_logs(ctx, logs, group):
    """Delete the runtime's log group until three reads in a row find it gone."""
    stop = time.monotonic() + _cap(ctx, 120.0)
    clean = 0
    while clean < 3:
        names = [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
        if group in names:
            clean = 0
            _guard(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() >= stop:
                raise AssertionError(f"log group {group} keeps reappearing")
            time.sleep(2.0)


def _remove_runtime(ctx, control, runtime_id):
    if _missing(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id), "ResourceNotFoundException"):
        return
    control.delete_agent_runtime(agentRuntimeId=runtime_id)
    _settle(
        ctx,
        lambda: _missing(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id), "ResourceNotFoundException"),
        bool, 600.0, "runtime delete",
    )


def _remove_provider(ctx, control, provider_id):
    """Delete the provider, which deletes its sessions and their volumes, and wait for it."""
    read = lambda: control.get_capacity_provider(capacityProviderId=provider_id)  # noqa: E731
    if _missing(read, "ResourceNotFoundException"):
        return
    control.delete_capacity_provider(capacityProviderId=provider_id)
    _settle(ctx, lambda: _missing(read, "ResourceNotFoundException"), bool, 900.0, "provider delete")


def _call_agent(data, runtime_arn, session, payload):
    """The agent's decoded answer; a session whose host is still starting answers 409 first."""
    pause = 2.0
    for attempt in range(10):
        try:
            reply = data.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn, runtimeSessionId=session,
                contentType="application/json", accept="application/json",
                payload=json.dumps(payload).encode(),
            )
            return json.loads(reply["response"].read())
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RetryableConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _hosts(ec2, provider_id):
    """The provider's managed instances that are not terminated."""
    found = []
    pages = ec2.get_paginator("describe_instances").paginate(
        IncludeManagedResources=True,
        Filters=[{"Name": f"tag:{_PROVIDER_KEY}", "Values": [provider_id]}],
    )
    for page in pages:
        for reservation in page["Reservations"]:
            found.extend(i for i in reservation["Instances"] if i["State"]["Name"] != "terminated")
    return found


def _volumes_on(ec2, instance_id):
    return ec2.describe_volumes(
        IncludeManagedResources=True,
        Filters=[{"Name": "attachment.instance-id", "Values": [instance_id]}],
    )["Volumes"]


def _provider_volumes(ec2, provider_id):
    """Ids of the volumes, in any state, that carry the provider's id tag."""
    ids = []
    pages = ec2.get_paginator("describe_volumes").paginate(
        IncludeManagedResources=True,
        Filters=[{"Name": f"tag:{_PROVIDER_KEY}", "Values": [provider_id]}],
    )
    for page in pages:
        ids.extend(v["VolumeId"] for v in page["Volumes"] if v["State"] != "deleted")
    return sorted(ids)


def _volume_state(ec2, volume_id):
    """The volume's state, or 'gone' once EC2 no longer knows it."""
    try:
        listed = ec2.describe_volumes(IncludeManagedResources=True, VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "gone"
        raise
    return listed[0]["State"] if listed else "gone"


def _end_session(ctx, data, ec2, provider_id, session):
    """Delete the session and wait until none of the provider's hosts is left."""
    _guard(
        lambda: data.delete_capacity_provider_session(capacityProviderId=provider_id, sessionId=session),
        "ResourceNotFoundException",
    )()
    _settle(ctx, lambda: _hosts(ec2, provider_id), lambda left: left == [], 900.0, "session hosts ending")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A session's first invocation creates the provider's EBS volume in the caller's account, at the
    declared size and in the host's zone, attached to the session's instance and mounted at the
    runtime's path; deleting the session deletes the volume.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-filesystem-configurations.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    subnet, group, zone = _build_network(ctx, ec2)
    bucket, key = _upload_agent(ctx, s3)
    operator_arn = _make_role(ctx, iam, "acvol-op", _operator_doc())
    execution_arn = _make_role(ctx, iam, "acvol-run", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"},
        ],
    })
    provider_id, provider_arn = _make_provider(ctx, control, operator_arn, subnet, group)
    runtime_arn = _make_runtime(ctx, control, bucket, key, execution_arn, provider_arn)

    session = "sim2real-vol-" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    ctx.on_cleanup(lambda: _end_session(ctx, data, ec2, provider_id, session))
    before_hosts = _hosts(ec2, provider_id)
    assert before_hosts == [], f"the provider runs {len(before_hosts)} instance(s) before any session"
    before_volumes = _provider_volumes(ec2, provider_id)
    assert before_volumes == [], f"the provider has {len(before_volumes)} volume(s) before any session"
    text = "volume-" + uuid.uuid4().hex
    seen = _call_agent(data, runtime_arn, session, {"text": text})
    assert "error" not in seen, f"the agent could not use {_MOUNT}: {seen!r}"
    assert seen["mounted"] is True, f"{_MOUNT} is not a mount point inside the agent: {seen!r}"
    assert seen["text"] == text, f"the agent read back {seen['text']!r}, not what it wrote"
    gib = 1024 ** 3
    assert (_SIZE_GIB - 1) * gib < seen["total_bytes"] <= _SIZE_GIB * gib, (
        f"the mounted file system holds {seen['total_bytes']} bytes, not about {_SIZE_GIB} GiB"
    )

    hosts = _settle(ctx, lambda: _hosts(ec2, provider_id), lambda h: len(h) >= 1, 120.0, "session host")
    assert len(hosts) == 1, f"one session runs on {len(hosts)} instances"
    host = hosts[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", host["InstanceId"]), (
        f"instance id shape: {len(host['InstanceId'])} chars"
    )
    sized = [v for v in _volumes_on(ec2, host["InstanceId"]) if v["Size"] == _SIZE_GIB]
    assert len(sized) == 1, (
        f"the session's instance has {len(sized)} attached {_SIZE_GIB} GiB volume(s), expected one"
    )
    volume = sized[0]
    volume_id = volume["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id shape: {len(volume_id)} chars"
    assert volume["State"] == "in-use", f"the volume is {volume['State']!r}, not in-use"
    assert volume["VolumeType"] == "gp3", f"the volume type is {volume['VolumeType']!r}"
    assert volume["AvailabilityZone"] == zone == host["Placement"]["AvailabilityZone"], (
        f"the volume sits in {volume['AvailabilityZone']!r}, the host in "
        f"{host['Placement']['AvailabilityZone']!r}, the subnet in {zone!r}"
    )
    attached = [a for a in volume["Attachments"] if a["InstanceId"] == host["InstanceId"]]
    assert [a["State"] for a in attached] == ["attached"], f"attachment rows: {attached!r}"
    on_host = sorted(v["VolumeId"] for v in _volumes_on(ec2, host["InstanceId"]))
    tagged = _provider_volumes(ec2, provider_id)
    assert volume_id in tagged and tagged == on_host, (
        f"{len(tagged)} volume(s) carry the provider tag after the first invocation, "
        f"{len(on_host)} are attached to the session's instance, "
        f"session volume tagged={volume_id in tagged}"
    )

    _end_session(ctx, data, ec2, provider_id, session)
    final = _settle(ctx, lambda: _volume_state(ec2, volume_id), lambda s: s in ("gone", "deleted"),
                    600.0, "session volume delete")
    assert final in ("gone", "deleted"), f"the deleted session's volume is still {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
