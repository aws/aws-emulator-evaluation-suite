"""first-invoke-provisions-hidden-managed-instance-in-own-subnet."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "first-invoke-provisions-hidden-managed-instance-in-own-subnet"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore", "ec2"]

_INSTANCE_TYPE = "m5.large"
_OPERATOR_POLICY = "arn:aws:iam::aws:policy/BedrockAgentCoreRuntimeInstancesOperatorRolePolicy"
_PROVIDER_TAG = "bedrock-agentcore:capacity-provider-id"

_SESSION_TAG = "bedrock-agentcore:runtime-session-id"

# The agent answers its host name and how many POSTs its process has served.
_AGENT = """\
import json
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer

SERVED = [0]


class Agent(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "Healthy"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        SERVED[0] += 1
        body = json.dumps({"host": socket.gethostname(), "served": SERVED[0]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A new session's first InvokeAgentRuntime launches one managed EC2 instance of the allowed type
    in the provider's subnet, tagged with the session, hidden from a plain DescribeInstances, and
    serving the agent; a later call on the session reaches the same process on that instance.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-instances-get-started-cli.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    vpc_id, subnet_id, group_id = _network(ctx, ec2, 71)
    bucket, key = _code_bucket(ctx, s3, _AGENT)
    operator_arn = _operator_role(ctx, iam)
    _, role_arn = _execution_role(ctx, iam, bucket, "acrun")
    provider_id, provider_arn = _capacity_provider(ctx, control, operator_arn, subnet_id, group_id)
    runtime_id, runtime_arn = _runtime(ctx, control, bucket, key, role_arn, provider_arn)

    before = _live(_instances(ec2, provider_id))
    assert before == [], f"a READY provider with no session already runs {len(before)} instance(s)"

    session_id = "sim2real-first-" + uuid.uuid4().hex
    ctx.on_cleanup(lambda: _end_session(ctx, data, ec2, provider_id, session_id))
    first = _invoke(data, runtime_arn, session_id, {})

    live = _wait(
        ctx,
        lambda: _live(_instances(ec2, provider_id)),
        lambda found: len(found) >= 1,
        120.0,
        "managed instance listed",
    )
    assert len(live) == 1, f"one session should run on one instance, found {len(live)}"
    instance = live[0]
    tags_by_key = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
    assert tags_by_key.get(_SESSION_TAG) == session_id, (
        f"the instance's session tag is {tags_by_key.get(_SESSION_TAG)!r}, expected the session id"
    )
    assert instance["InstanceType"] == _INSTANCE_TYPE, (
        f"instance type {instance['InstanceType']!r} is not the allowed {_INSTANCE_TYPE!r}"
    )
    assert instance.get("SubnetId") == subnet_id and instance.get("VpcId") == vpc_id, (
        "the instance is not in the capacity provider's own subnet and VPC"
    )
    assert group_id in [g["GroupId"] for g in instance.get("SecurityGroups", [])], (
        f"the provider's security group is not on the instance: {instance.get('SecurityGroups')!r}"
    )
    operator = instance.get("Operator", {})
    assert operator.get("Managed") is True, f"the instance is not a managed instance: {operator!r}"
    assert operator.get("Principal") == "bedrock-agentcore.amazonaws.com", (
        f"the instance's operator principal is {operator.get('Principal')!r}"
    )
    assert first["host"] == instance["PrivateDnsName"], (
        f"the agent runs on host {first['host']!r}, not on the listed instance "
        f"{instance['PrivateDnsName']!r}"
    )

    plain = _instances(ec2, provider_id, include_managed=False)
    assert plain == [], (
        f"DescribeInstances without IncludeManagedResources listed {len(plain)} managed instance(s)"
    )

    again = _invoke(data, runtime_arn, session_id, {})
    assert again == {"host": instance["PrivateDnsName"], "served": first["served"] + 1}, (
        f"the session's second call should reach the same process on the same instance: {again!r}"
    )

    _end_session(ctx, data, ec2, provider_id, session_id)
    _delete_runtime(ctx, control, runtime_id)
    _delete_provider(ctx, control, provider_id)
    _drain_subnet(ctx, ec2, subnet_id)


def _budget_s(ctx, cap_s):
    """cap_s, bounded by the runner's remaining time so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _wait(ctx, read, done, cap_s, what):
    """Read until done(value); back off from 2 s; raise naming the last value when time runs out."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: condition not reached; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _teardown(undo, *not_found):
    """A cleanup running undo() that raises on every failure but the resource's own not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(read, code):
    """True once read() raises the resource's not-found code."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _delete_in_vpc(ec2, delete):
    """Delete a VPC member, waiting out the ENIs a terminated instance is still releasing."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 2, 60.0)


def _network(ctx, ec2, cidr_octet):
    """A VPC with one subnet where the instance type is offered, an S3 gateway route and a group."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offered in {sorted(offered)!r}"
    vpc_id = ec2.create_vpc(
        CidrBlock=f"10.{cidr_octet}.0.0/16", TagSpecifications=spec("vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_in_vpc(ec2, lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id has no vpc- form ({len(vpc_id)} chars)"
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=f"10.{cidr_octet}.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_in_vpc(ec2, lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"subnet id has no subnet- form ({len(subnet_id)} chars)"
    )
    main_table = ec2.describe_route_tables(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "association.main", "Values": ["true"]},
        ]
    )["RouteTables"][0]["RouteTableId"]
    # The instance has no internet path; the agent's code zip is fetched from S3 over this route.
    endpoint_id = ec2.create_vpc_endpoint(
        VpcId=vpc_id,
        ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway",
        RouteTableIds=[main_table],
        TagSpecifications=spec("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]),
            "InvalidVpcEndpointId.NotFound",
        )
    )
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-acec2"),
        Description="sim2real agent instances",
        VpcId=vpc_id,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_in_vpc(ec2, lambda: ec2.delete_security_group(GroupId=group_id))
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), (
        f"security group id has no sg- form ({len(group_id)} chars)"
    )
    return vpc_id, subnet_id, group_id


def _trust(ctx):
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


def _operator_role(ctx, iam):
    """The role AgentCore assumes to launch and terminate the provider's instances."""
    name = ctx.unique_name("sim2real-xsvc-acop")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(ctx),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_OPERATOR_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_OPERATOR_POLICY),
            "NoSuchEntity",
        )
    )
    return arn


def _execution_role(ctx, iam, bucket, label):
    """A runtime execution role that may read the code zip and write the runtime's logs."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(ctx),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
            },
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="agent-code", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent-code"), "NoSuchEntity"
        )
    )
    return name, arn


def _code_bucket(ctx, s3, source):
    """A private bucket holding the agent's zip; returns (bucket, key)."""
    bucket = ctx.unique_name("sim2real-xsvc-acode").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent.py", source)
    s3.put_object(Bucket=bucket, Key="agent.zip", Body=archive.getvalue())
    return bucket, "agent.zip"


def _empty_and_delete(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _capacity_provider(ctx, control, operator_arn, subnet_id, group_id):
    """A READY Instances capacity provider on the check's own subnet; returns (id, arn)."""
    name = ("sim2real_" + uuid.uuid4().hex)[:40]
    created = None
    delay = 2.0
    for attempt in range(10):
        try:
            created = control.create_capacity_provider(
                name=name,
                permissionsConfiguration={"capacityProviderOperatorRoleArn": operator_arn},
                computeConfiguration={
                    "ec2Configuration": {
                        "launchTemplateSource": {
                            "launchParameters": {
                                "operatingSystem": "LINUX_X86_64",
                                "instanceRequirements": {"allowedInstanceTypes": [_INSTANCE_TYPE]},
                            }
                        },
                        "vpcConfiguration": {"subnets": [subnet_id], "securityGroups": [group_id]},
                        "lifecycleConfiguration": {"maxLifetime": 3600},
                    }
                },
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new operator role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    provider_id = created["capacityProviderId"]
    ctx.on_cleanup(lambda: _delete_provider(ctx, control, provider_id))
    provider_arn = created["capacityProviderArn"]
    # The id is the provider's name with a 10-character suffix; the ARN names that id.
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", provider_id), (
        f"capacity provider id is not the name {name!r} plus a 10-character suffix"
    )
    provider_form = (
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":capacity-provider/{re.escape(provider_id)}"
    )
    assert re.fullmatch(provider_form, provider_arn), (
        "capacity provider ARN is not arn:<partition>:bedrock-agentcore:<region>:<account>"
        f":capacity-provider/<id> ({len(provider_arn)} chars)"
    )
    ready = _wait(
        ctx,
        lambda: control.get_capacity_provider(capacityProviderId=provider_id),
        lambda r: r["status"] != "CREATING",
        300.0,
        "capacity provider create",
    )
    assert ready["status"] == "READY", (
        f"capacity provider ended {ready['status']!r}: {ready.get('statusCode')!r}"
    )
    return provider_id, provider_arn


def _runtime(ctx, control, bucket, key, role_arn, provider_arn):
    """A READY code-zip agent runtime hosted on the capacity provider; returns (id, arn)."""
    name = ("sim2real_" + uuid.uuid4().hex)[:40]
    created = None
    delay = 2.0
    for attempt in range(10):
        try:
            created = control.create_agent_runtime(
                agentRuntimeName=name,
                agentRuntimeArtifact={
                    "codeConfiguration": {
                        "code": {"s3": {"bucket": bucket, "prefix": key}},
                        "runtime": "PYTHON_3_13",
                        "entryPoint": ["agent.py"],
                    }
                },
                roleArn=role_arn,
                capacityProviderConfiguration={"capacityProviderArn": provider_arn},
                lifecycleConfiguration={"idleRuntimeSessionTimeout": 300, "maxLifetime": 1800},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    runtime_id = created["agentRuntimeId"]
    logs = ctx.client("logs")
    # The runtime writes this group itself; it outlives the runtime unless reaped after its delete.
    group = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, group))
    ctx.on_cleanup(lambda: _delete_runtime(ctx, control, runtime_id))
    runtime_arn = created["agentRuntimeArn"]
    # The id is the runtime's name with a 10-character suffix; the ARN names that id.
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", runtime_id), (
        f"agent runtime id is not the name {name!r} plus a 10-character suffix"
    )
    runtime_form = (
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":runtime/{re.escape(runtime_id)}"
    )
    assert re.fullmatch(runtime_form, runtime_arn), (
        "agent runtime ARN is not arn:<partition>:bedrock-agentcore:<region>:<account>"
        f":runtime/<id> ({len(runtime_arn)} chars)"
    )
    ready = _wait(
        ctx,
        lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
        lambda r: r["status"] not in ("CREATING", "UPDATING"),
        900.0,
        "agent runtime create",
    )
    assert ready["status"] == "READY", (
        f"agent runtime ended {ready['status']!r}: {ready.get('failureReason')!r}"
    )
    return runtime_id, runtime_arn


def _reap_log_group(ctx, logs, name, reads=3):
    """Delete the log group until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
                raise AssertionError(f"log group {name} still present after repeated deletes")
            time.sleep(2.0)


def _delete_runtime(ctx, control, runtime_id):
    """Delete the runtime and wait until Get answers not-found, so the provider can go next."""
    # A deleted runtime refuses a repeated delete with AccessDeniedException, so read first.
    if _gone(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id), "ResourceNotFoundException"):
        return
    control.delete_agent_runtime(agentRuntimeId=runtime_id)
    _wait(
        ctx,
        lambda: _gone(
            lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
            "ResourceNotFoundException",
        ),
        bool,
        600.0,
        "agent runtime delete",
    )


def _delete_provider(ctx, control, provider_id):
    """Delete the provider (it ends its sessions) and wait until Get answers not-found."""
    if _gone(
        lambda: control.get_capacity_provider(capacityProviderId=provider_id),
        "ResourceNotFoundException",
    ):
        return
    control.delete_capacity_provider(capacityProviderId=provider_id)
    _wait(
        ctx,
        lambda: _gone(
            lambda: control.get_capacity_provider(capacityProviderId=provider_id),
            "ResourceNotFoundException",
        ),
        bool,
        900.0,
        "capacity provider delete",
    )


def _invoke(data, runtime_arn, session_id, payload):
    """One invocation's decoded JSON answer; a session still provisioning answers 409 first."""
    delay = 2.0
    for attempt in range(10):
        try:
            resp = data.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn,
                runtimeSessionId=session_id,
                contentType="application/json",
                accept="application/json",
                payload=json.dumps(payload).encode(),
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RetryableConflictException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
            continue
        assert resp["runtimeSessionId"] == session_id, (
            f"the answer names another session: {resp['runtimeSessionId']!r}"
        )
        return json.loads(resp["response"].read())
    raise AssertionError("unreachable")


def _instances(ec2, provider_id, include_managed=True):
    """Every instance tagged with the provider's id, managed ones included unless asked not to."""
    kwargs = {"Filters": [{"Name": f"tag:{_PROVIDER_TAG}", "Values": [provider_id]}]}
    if include_managed:
        kwargs["IncludeManagedResources"] = True
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(**kwargs):
        for reservation in page["Reservations"]:
            found.extend(reservation["Instances"])
    return found


def _live(instances):
    return [i for i in instances if i["State"]["Name"] not in ("shutting-down", "terminated")]


def _end_session(ctx, data, ec2, provider_id, session_id):
    """Delete the session and wait until none of the provider's instances is left running."""
    try:
        data.delete_capacity_provider_session(capacityProviderId=provider_id, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(
        ctx,
        lambda: [i for i in _instances(ec2, provider_id) if i["State"]["Name"] != "terminated"],
        lambda left: not left,
        900.0,
        "session instances terminating",
    )


def _drain_subnet(ctx, ec2, subnet_id):
    """Wait until no network interface is left in the subnet, so the network can be deleted."""
    _wait(
        ctx,
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"],
        lambda enis: not enis,
        600.0,
        "subnet network interfaces released",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
