"""delete-capacity-provider-session-unknown-id-rejected-and-instance-kept."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-capacity-provider-session-unknown-id-rejected-and-instance-kept"
GROUP = "overly-permissive"
SERVICES = ["bedrock-agentcore", "ec2"]

_INSTANCE_TYPE = "m5.large"
_OPERATOR_POLICY = "arn:aws:iam::aws:policy/BedrockAgentCoreRuntimeInstancesOperatorRolePolicy"
_PROVIDER_TAG = "bedrock-agentcore:capacity-provider-id"

# The agent answers its host name.
_AGENT = """\
import json
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer


class Agent(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "Healthy"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.dumps({"host": socket.gethostname()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteCapacityProviderSession naming a session never started is refused with
    ResourceNotFoundException; the live session's instance keeps running and serving until its own
    delete ends it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-instances-get-started-cli.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    _, subnet_id, group_id = _network(ctx, ec2, 75)
    bucket, key = _code_bucket(ctx, s3, _AGENT)
    operator_arn = _operator_role(ctx, iam)
    _, role_arn = _execution_role(ctx, iam, bucket, "acneg")
    provider_id, provider_arn = _capacity_provider(ctx, control, operator_arn, subnet_id, group_id)
    runtime_id, runtime_arn = _runtime(ctx, control, bucket, key, role_arn, provider_arn)

    session_id = "sim2real-kept-" + uuid.uuid4().hex
    ctx.on_cleanup(lambda: _end_session(ctx, data, ec2, provider_id, session_id))
    served = _invoke(data, runtime_arn, session_id, {})
    live = _wait(
        ctx,
        lambda: _live(_instances(ec2, provider_id)),
        lambda found: len(found) >= 1,
        120.0,
        "managed instance listed",
    )
    assert len(live) == 1, f"one session should run on one instance, found {len(live)}"
    instance_id = live[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"instance id has no i- form ({len(instance_id)} chars)"
    )
    host = live[0]["PrivateDnsName"]
    assert served["host"] == host, "the agent did not answer from the session's listed instance"

    unknown = "sim2real-never-" + uuid.uuid4().hex
    code, message = _error(
        lambda: data.delete_capacity_provider_session(capacityProviderId=provider_id, sessionId=unknown)
    )
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code!r}"
    expected = f"CapacityProviderSession not found: {unknown}"
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    def read_state():
        found = ec2.describe_instances(InstanceIds=[instance_id], IncludeManagedResources=True)
        return [i["State"]["Name"] for r in found["Reservations"] for i in r["Instances"]]

    assert read_state() == ["running"], "the refused delete stopped the live session's instance"
    still = _invoke(data, runtime_arn, session_id, {})
    assert still == {"host": host}, f"the live session no longer answers from its instance: {still!r}"

    deleted = data.delete_capacity_provider_session(
        capacityProviderId=provider_id, sessionId=session_id
    )
    assert deleted["status"] == "Deprovisioning", f"the live session's delete answered {deleted!r}"
    states = _wait(ctx, read_state, lambda s: s == ["terminated"], 900.0, "instance termination")
    assert states == ["terminated"], f"the deleted session's instance is {states!r}"

    _delete_runtime(ctx, control, runtime_id)
    _delete_provider(ctx, control, provider_id)
    _drain_subnet(ctx, ec2, subnet_id)


def _error(call):
    """(code, message) of the ClientError call() raises; a success is itself a failure."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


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
