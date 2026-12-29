"""session-volume-kept-across-idle-instance-stop-and-reattached-on-resume."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-volume-kept-across-idle-instance-stop-and-reattached-on-resume"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore", "ec2"]

_TYPE = "m5.large"
_VOLUME = "workspace"
_MOUNT = "/mnt/workspace"
_SIZE_GIB = 1
_CP_TAG = "bedrock-agentcore:capacity-provider-id"

# Answers every POST with where it runs, whether the volume is mounted and the note it holds.
_AGENT_SOURCE = """\
import json
import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer

MOUNT = "/mnt/workspace"
NOTE = os.path.join(MOUNT, "note.txt")


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, doc):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping":
            self._send(200, {"status": "Healthy"})
        else:
            self._send(404, {})

    def _body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_POST(self):
        request = json.loads(self._body() or b"{}")
        problem = None
        if "write" in request:
            try:
                with open(NOTE, "w") as fh:
                    fh.write(request["write"])
            except OSError as exc:
                problem = type(exc).__name__
        note = None
        if os.path.exists(NOTE):
            with open(NOTE) as fh:
                note = fh.read()
        self._send(200, {
            "host": socket.gethostname(),
            "mounted": os.path.ismount(MOUNT),
            "note": note,
            "problem": problem,
            "fields": sorted(request),
        })

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """After a session's only agent is stopped and its instance terminates, the provider volume
    stays with the session; the next invoke runs on a new instance with that volume re-attached
    and its file intact.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-instances-how-it-works.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-filesystem-configurations.html
    """
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    subnet_id, _, sg_id = _make_network(ctx, ec2)
    bucket, key = _upload_agent(ctx, s3)
    operator_arn = _make_role(ctx, iam, "acrop", _operator_policy())
    exec_arn = _make_role(ctx, iam, "acrex", _execution_policy(ctx, bucket))
    cp_id, cp_arn = _make_provider(ctx, control, operator_arn, subnet_id, sg_id)
    rt_arn = _make_runtime(ctx, control, bucket, key, exec_arn, cp_arn)

    session = "sim2real-resume-" + uuid.uuid4().hex
    ctx.on_cleanup(lambda: _drop_session(ctx, agentcore, ec2, cp_id, session))
    text = "kept-" + uuid.uuid4().hex
    first = _call(agentcore, rt_arn, session, {"write": text})
    assert first["mounted"] is True and first["note"] == text, (
        f"the agent did not keep its note on the mounted volume: {first!r}"
    )
    first_live = _poll(
        ctx, lambda: _running(ec2, cp_id), lambda found: len(found) >= 1, 180.0, "session instance"
    )
    assert len(first_live) == 1, f"one session runs on {len(first_live)} instances"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", first_live[0]["InstanceId"]), (
        f"instance id {first_live[0]['InstanceId']!r} is malformed"
    )
    roots = _root_ids(first_live[0])
    assert len(roots) == 1, f"the instance lists {len(roots)} root volumes"
    vols = _poll(
        ctx,
        lambda: [v for v in _volumes(ec2, cp_id) if v["VolumeId"] not in roots],
        lambda found: any(v["State"] == "in-use" for v in found),
        180.0,
        "provider volume in use",
    )
    assert len(vols) == 1, f"one named volume should give one EBS volume, found {len(vols)}"
    vol_id = vols[0]["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol_id), (
        f"volume id {vol_id!r} is malformed"
    )
    old = [a["InstanceId"] for a in vols[0].get("Attachments", [])]
    assert old == [first_live[0]["InstanceId"]], "the volume is not on the session's instance"

    stopped = agentcore.stop_runtime_session(agentRuntimeArn=rt_arn, runtimeSessionId=session)
    assert stopped["runtimeSessionId"] == session, "the stop answer names another session"
    # With the session's only agent stopped, the provider terminates the session's instance.
    gone = _poll(
        ctx,
        lambda: _instance_state(ec2, old[0]),
        lambda state: state == "terminated",
        900.0,
        "session instance terminated",
    )
    assert gone == "terminated", f"the session instance is {gone!r}"
    kept = _poll(
        ctx,
        lambda: [
            (v["VolumeId"], v["State"], len(v.get("Attachments", [])))
            for v in _volumes(ec2, cp_id)
            if v["VolumeId"] not in roots and v["State"] != "deleted"
        ],
        lambda rows: any(state == "available" for _, state, _ in rows),
        300.0,
        "volume detached and kept",
    )
    assert kept == [(vol_id, "available", 0)], (
        f"after the instance stopped the provider volumes are {[(s, n) for _, s, n in kept]!r}; "
        "expected the session's one volume, kept and detached"
    )

    resumed = _call(agentcore, rt_arn, session, {})
    assert resumed["note"] == text and resumed["mounted"] is True, (
        f"the resumed session does not see the note written before the stop: {resumed!r}"
    )
    assert resumed["host"] != first["host"], "the resumed session answered from the stopped host"
    live = _poll(
        ctx, lambda: _running(ec2, cp_id), lambda found: len(found) >= 1, 180.0, "resumed instance"
    )
    assert len(live) == 1, f"the resumed session runs on {len(live)} instances"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", live[0]["InstanceId"]), (
        f"instance id {live[0]['InstanceId']!r} is malformed"
    )
    roots |= _root_ids(live[0])
    again = _poll(
        ctx,
        lambda: [
            (v["VolumeId"], v["State"], [a["InstanceId"] for a in v.get("Attachments", [])])
            for v in _volumes(ec2, cp_id)
            if v["VolumeId"] not in roots and v["State"] != "deleted"
        ],
        lambda rows: any(state == "in-use" for _, state, _ in rows),
        180.0,
        "volume re-attached",
    )
    assert again == [(vol_id, "in-use", [live[0]["InstanceId"]])], (
        "the resumed session's instance does not hold the same volume: "
        f"{[(v == vol_id, s, [i == live[0]['InstanceId'] for i in a]) for v, s, a in again]!r}"
    )
    assert live[0]["InstanceId"] != old[0], "the resumed session reused the terminated instance"


def _instance_state(ec2, instance_id):
    found = ec2.describe_instances(InstanceIds=[instance_id], IncludeManagedResources=True)
    return found["Reservations"][0]["Instances"][0]["State"]["Name"]


def _cap(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 15.0))


def _poll(ctx, read, ok, want_s, label):
    """Repeat read() until ok(value) holds; back off from 1 s; fail with the last value."""
    stop_at = time.monotonic() + _cap(ctx, want_s)
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop_at:
            raise AssertionError(f"{label} never reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _undo(fn, *missing):
    """Cleanup calling fn(); only the resource's not-found codes are swallowed."""

    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _absent(read, code):
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _retry_vpc_delete(fn):
    """A VPC member is refused while a released interface still sits in it; wait it out."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _make_network(ctx, ec2):
    """Own VPC, one subnet in a zone offering the instance type, an S3 gateway route, a group."""

    def tagged(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    offering = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]
    offered = {row["Location"] for row in offering}
    usable = sorted(
        az["ZoneName"]
        for az in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if az["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE}: {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_vpc_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.84.4.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=tagged("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_vpc_delete(lambda: ec2.delete_subnet(SubnetId=subnet)))
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"]
    assert len(tables) == 1, f"the new VPC has {len(tables)} main route tables"
    # The instances have no internet route; the code zip comes from S3 through this endpoint.
    gateway = ec2.create_vpc_endpoint(
        VpcId=vpc,
        VpcEndpointType="Gateway",
        ServiceName=f"com.amazonaws.{ctx.region}.s3",
        RouteTableIds=[tables[0]["RouteTableId"]],
        TagSpecifications=tagged("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(
        _undo(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[gateway]), "InvalidVpcEndpointId.NotFound")
    )
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-acres"),
        Description="sim2real session volume agents",
        VpcId=vpc,
        TagSpecifications=tagged("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_vpc_delete(lambda: ec2.delete_security_group(GroupId=sg)))
    return subnet, usable[0], sg


def _upload_agent(ctx, s3):
    bucket = ctx.unique_name("sim2real-acres-code").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("agent.py", _AGENT_SOURCE)
    s3.put_object(Bucket=bucket, Key="bundle/agent.zip", Body=blob.getvalue())
    return bucket, "bundle/agent.zip"


def _remove_bucket(s3, bucket):
    try:
        listing = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for item in listing:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _trust_document(ctx):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
                }
            ],
        }
    )


def _operator_policy():
    """What AgentCore needs to run the provider's instances and volumes, scoped by its tags."""
    cp_request = {"Null": {f"aws:RequestTag/{_CP_TAG}": "false"}}
    cp_resource = {"Null": {f"aws:ResourceTag/{_CP_TAG}": "false"}}
    managed = {"StringEquals": {"ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"}}
    ec2_arn = "arn:aws:ec2:*:*:"
    asg = "arn:*:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/agentcore-managed-instances-*"
    rule = "arn:*:events:*:*:rule/agentcore-lifecycle-events-*"
    made = [ec2_arn + k + "/*" for k in ("fleet", "instance", "network-interface", "volume")]
    made.append(ec2_arn + "launch-template/*")

    def allow(actions, resources, condition=None):
        statement = {"Effect": "Allow", "Action": actions, "Resource": resources}
        if condition:
            statement["Condition"] = condition
        return statement

    reads = [
        "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations", "ec2:DescribeInstances",
        "ec2:DescribeInstanceStatus", "ec2:DescribeInstanceTypeOfferings",
        "ec2:DescribeInstanceTypes", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
        "ec2:DescribeVolumes", "ec2:DescribeLaunchTemplateVersions",
        "ec2:DescribeNetworkInterfaces", "autoscaling:DescribeAutoScalingInstances",
        "autoscaling:DescribeAutoScalingGroups",
    ]
    statements = [
        allow(reads, "*"),
        allow(["events:DescribeRule"], rule),
        allow(["ec2:CreateVolume"], ec2_arn + "volume/*", cp_request),
        allow(["ec2:AttachVolume"], [ec2_arn + "volume/*", ec2_arn + "instance/*"], managed),
        allow(["ec2:CreateLaunchTemplate"], ec2_arn + "launch-template/*", cp_request),
        allow(
            ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
            ec2_arn + "launch-template/*",
            managed,
        ),
        allow(["autoscaling:CreateAutoScalingGroup"], asg, cp_request),
        allow(
            [
                "autoscaling:UpdateAutoScalingGroup", "autoscaling:PutLifecycleHook",
                "autoscaling:CompleteLifecycleAction", "autoscaling:LaunchInstances",
            ],
            asg,
            cp_resource,
        ),
        allow(
            ["ec2:RunInstances", "ec2:CreateNetworkInterface", "ec2:CreateFleet"],
            [ec2_arn + "subnet/*", ec2_arn + "security-group/*"],
        ),
        allow(
            ["ec2:RunInstances", "ec2:CreateFleet"],
            ec2_arn + "image/*",
            {"StringEquals": {"ec2:Owner": "amazon"}},
        ),
        allow(["ec2:CreateFleet"], ec2_arn + "fleet/*"),
        allow(["ec2:CreateFleet", "ec2:RunInstances"], ec2_arn + "launch-template/*", cp_resource),
        allow(
            ["ec2:CreateFleet", "ec2:RunInstances"],
            [ec2_arn + k + "/*" for k in ("instance", "network-interface", "volume")],
            cp_request,
        ),
        allow(
            ["ec2:CreateTags"],
            made,
            {
                "StringEquals": {
                    "ec2:CreateAction": [
                        "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume",
                        "CreateNetworkInterface",
                    ]
                }
            },
        ),
        allow(
            ["ec2:CreateTags"],
            made,
            dict(managed, **{"ForAllValues:StringLike": {"aws:TagKeys": "bedrock-agentcore:*"}}),
        ),
        allow(
            ["ec2:AttachNetworkInterface"],
            [ec2_arn + "instance/*", ec2_arn + "network-interface/*"],
            managed,
        ),
        allow(
            ["events:PutRule", "events:PutTargets", "events:RemoveTargets"],
            rule,
            {"StringEquals": {"events:ManagedBy": "bedrock-agentcore.amazonaws.com"}},
        ),
        allow(
            ["iam:CreateServiceLinkedRole"],
            "arn:aws:iam::*:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling",
        ),
    ]
    return {"Version": "2012-10-17", "Statement": statements}


def _execution_policy(ctx, bucket):
    """The agent's own role: read its code zip and write its runtime logs."""
    logs_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": logs_arn,
            },
        ],
    }


def _make_role(ctx, iam, label, document):
    name = ctx.unique_name(f"sim2real-{label}")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust_document(ctx),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
    )
    return arn


def _while_role_propagates(create):
    """A role made moments ago is refused with ValidationException until IAM shows it."""
    pause = 2.0
    for attempt in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("role never became usable")


def _make_provider(ctx, control, operator_arn, subnet_id, sg_id):
    name = "sim2real_res_" + uuid.uuid4().hex[:24]
    compute = {
        "ec2Configuration": {
            "launchTemplateSource": {
                "launchParameters": {
                    "operatingSystem": "LINUX_X86_64",
                    "instanceRequirements": {"allowedInstanceTypes": [_TYPE]},
                }
            },
            "vpcConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id]},
            "volumes": [{"ebsConfiguration": {"name": _VOLUME, "sizeGiB": _SIZE_GIB}}],
            "lifecycleConfiguration": {"idleInstanceTimeout": 60, "maxLifetime": 3600},
        }
    }
    made = _while_role_propagates(
        lambda: control.create_capacity_provider(
            name=name,
            permissionsConfiguration={"capacityProviderOperatorRoleArn": operator_arn},
            computeConfiguration=compute,
            tags={"sim2real": CHECK},
        )
    )
    cp_id = made["capacityProviderId"]
    ctx.on_cleanup(lambda: _remove_provider(ctx, control, cp_id))
    cp_arn = made["capacityProviderArn"]
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", cp_id), (
        f"capacity provider id {cp_id!r} is not its name and a 10-character suffix"
    )
    assert re.fullmatch(
        rf"arn:aws(-[^:]+)?:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":capacity-provider/{re.escape(cp_id)}",
        cp_arn,
    ), f"capacity provider ARN {cp_arn!r} does not name this provider"
    state = _poll(
        ctx,
        lambda: control.get_capacity_provider(capacityProviderId=cp_id)["status"],
        lambda status: status != "CREATING",
        300.0,
        "capacity provider leaves CREATING",
    )
    assert state == "READY", f"capacity provider ended {state!r}"
    return cp_id, cp_arn


def _make_runtime(ctx, control, bucket, key, exec_arn, cp_arn):
    name = "sim2real_res_" + uuid.uuid4().hex[:24]
    made = _while_role_propagates(
        lambda: control.create_agent_runtime(
            agentRuntimeName=name,
            agentRuntimeArtifact={
                "codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": key}},
                    "runtime": "PYTHON_3_13",
                    "entryPoint": ["agent.py"],
                }
            },
            roleArn=exec_arn,
            capacityProviderConfiguration={"capacityProviderArn": cp_arn},
            filesystemConfigurations=[
                {"capacityProviderVolume": {"volumeName": _VOLUME, "mountPath": _MOUNT}}
            ],
            lifecycleConfiguration={"idleRuntimeSessionTimeout": 60, "maxLifetime": 1800},
            protocolConfiguration={"serverProtocol": "HTTP"},
            tags={"sim2real": CHECK},
        )
    )
    rt_id = made["agentRuntimeId"]
    logs = ctx.client("logs")
    # The runtime creates this group on its own and it survives the runtime's delete.
    group = f"/aws/bedrock-agentcore/runtimes/{rt_id}-DEFAULT"
    ctx.on_cleanup(lambda: _purge_log_group(ctx, logs, group))
    ctx.on_cleanup(lambda: _remove_runtime(ctx, control, rt_id))
    rt_arn = made["agentRuntimeArn"]
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", rt_id), (
        f"agent runtime id {rt_id!r} is not its name and a 10-character suffix"
    )
    assert re.fullmatch(
        rf"arn:aws(-[^:]+)?:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":runtime/{re.escape(rt_id)}",
        rt_arn,
    ), f"agent runtime ARN {rt_arn!r} does not name this runtime"
    state = _poll(
        ctx,
        lambda: control.get_agent_runtime(agentRuntimeId=rt_id),
        lambda got: got["status"] not in ("CREATING", "UPDATING"),
        900.0,
        "agent runtime settles",
    )
    assert state["status"] == "READY", (
        f"agent runtime ended {state['status']!r}: {state.get('failureReason')!r}"
    )
    return rt_arn


def _purge_log_group(ctx, logs, name):
    """Delete the group until three reads running find it gone; a late write can bring it back."""
    stop_at = time.monotonic() + _cap(ctx, 120.0)
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() >= stop_at:
                raise AssertionError(f"log group {name} keeps coming back")
            time.sleep(2.0)


def _remove_runtime(ctx, control, rt_id):
    def read():
        return control.get_agent_runtime(agentRuntimeId=rt_id)

    # A second delete of a deleted runtime is refused with AccessDeniedException; read first.
    if _absent(read, "ResourceNotFoundException"):
        return
    control.delete_agent_runtime(agentRuntimeId=rt_id)
    _poll(ctx, lambda: _absent(read, "ResourceNotFoundException"), bool, 600.0, "runtime deleted")


def _remove_provider(ctx, control, cp_id):
    def read():
        return control.get_capacity_provider(capacityProviderId=cp_id)

    if _absent(read, "ResourceNotFoundException"):
        return
    control.delete_capacity_provider(capacityProviderId=cp_id)
    _poll(ctx, lambda: _absent(read, "ResourceNotFoundException"), bool, 900.0, "provider deleted")


def _call(agentcore, rt_arn, session, body):
    """One decoded answer; a session still being provisioned answers 409 retryable first."""
    pause = 2.0
    for attempt in range(10):
        try:
            answer = agentcore.invoke_agent_runtime(
                agentRuntimeArn=rt_arn,
                runtimeSessionId=session,
                contentType="application/json",
                accept="application/json",
                payload=json.dumps(body).encode(),
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RetryableConflictException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        return json.loads(answer["response"].read())
    raise AssertionError("invoke never answered")


def _tagged_filter(cp_id):
    return [{"Name": f"tag:{_CP_TAG}", "Values": [cp_id]}]


def _running(ec2, cp_id):
    found = []
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=_tagged_filter(cp_id), IncludeManagedResources=True
    )
    for page in pages:
        for reservation in page["Reservations"]:
            found += [
                i for i in reservation["Instances"]
                if i["State"]["Name"] not in ("shutting-down", "terminated")
            ]
    return found


def _volumes(ec2, cp_id):
    found = []
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=_tagged_filter(cp_id), IncludeManagedResources=True
    )
    for page in pages:
        found += page["Volumes"]
    return found


def _root_ids(instance):
    """The instance's own root volume, which also carries the provider tag."""
    root = instance.get("RootDeviceName")
    return {
        m["Ebs"]["VolumeId"]
        for m in instance.get("BlockDeviceMappings", [])
        if m["DeviceName"] == root and "Ebs" in m
    }


def _drop_session(ctx, agentcore, ec2, cp_id, session):
    """Delete the session, then wait until the provider runs no instance for it."""
    try:
        agentcore.delete_capacity_provider_session(capacityProviderId=cp_id, sessionId=session)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: _running(ec2, cp_id), lambda found: not found, 900.0, "session instance gone")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
