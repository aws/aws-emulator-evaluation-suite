"""security-group-held-by-a-running-glue-job-interface-delete-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-held-by-a-running-glue-job-interface-delete-rejected"
GROUP = "vpc-placement"
SERVICES = ["ec2", "glue"]

_VPC_CIDR = "10.74.0.0/16"
_SUBNET_CIDR = "10.74.8.0/24"
_RELEASE_KEY = "placement/release.json"
_REPORT_KEY = "placement/report.json"
_SCRIPT_KEY = "placement/hold_until_released.py"
_RUN_BUDGET_S = 900
_INTERFACE_BUDGET_S = 600
_RELEASE_BUDGET_S = 480
_ENDED = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"}

# The job holds until the check writes a release token, then echoes that token back.
_SCRIPT = b'''import json
import sys
import time

import boto3
from awsglue.utils import getResolvedOptions

opts = getResolvedOptions(sys.argv, ["report_bucket", "release_key", "report_key", "report_region"])
s3 = boto3.client("s3", region_name=opts["report_region"])
token = None
for _ in range(120):
    try:
        body = s3.get_object(Bucket=opts["report_bucket"], Key=opts["release_key"])["Body"].read()
        token = json.loads(body)["token"]
        break
    except s3.exceptions.ClientError:
        time.sleep(4)
s3.put_object(
    Bucket=opts["report_bucket"],
    Key=opts["report_key"],
    Body=json.dumps({"token": token}).encode(),
)
print("released" if token else "never released")
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                             {"Key": "Name", "Value": name}]}]


def _network(ctx, ec2, name: str) -> tuple[str, str, str, str]:
    """A VPC, one subnet, a self-referencing security group and an S3 gateway endpoint."""
    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), "CreateVpc returned a malformed VpcId"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available Availability Zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), "CreateSubnet returned a malformed SubnetId"

    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real glue job interfaces", VpcId=vpc,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), "CreateSecurityGroup returned a malformed GroupId"
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535,
        "UserIdGroupPairs": [{"GroupId": sg}],
    }])

    services = ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-type", "Values": ["Gateway"]}])["ServiceNames"]
    s3_service = [s for s in services if s.rsplit(".", 1)[-1] == "s3"]
    assert len(s3_service) == 1, f"expected one S3 gateway service, the region lists {services!r}"
    main_tables = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]},
    ])["RouteTables"]
    assert len(main_tables) == 1, f"the new VPC has {len(main_tables)} main route tables"
    endpoint = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway", VpcId=vpc, ServiceName=s3_service[0],
        RouteTableIds=[main_tables[0]["RouteTableId"]],
        TagSpecifications=_tag_spec("vpc-endpoint", name),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, endpoint))
    assert re.fullmatch(r"vpce-[0-9a-f]+", endpoint), (
        "CreateVpcEndpoint returned a malformed VpcEndpointId")
    return vpc, subnet, sg, zones[0]


def _delete_endpoint(ec2, endpoint: str) -> None:
    """Delete the gateway endpoint and wait until it no longer holds the VPC."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint])
    _poll(
        lambda: [e["State"] for e in ec2.describe_vpc_endpoints(Filters=[
            {"Name": "vpc-endpoint-id", "Values": [endpoint]}])["VpcEndpoints"]],
        lambda states: all(s.lower() == "deleted" for s in states),
        120, "the gateway endpoint delete",
    )


def _bucket(ctx, s3, name: str) -> None:
    """A bucket holding the job script, the release token and the job's report."""
    # us-east-1 is the one Region that refuses a LocationConstraint naming itself.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key=_SCRIPT_KEY, Body=_SCRIPT)
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_objects(Bucket=name, Delete={"Objects": [
            {"Key": _SCRIPT_KEY}, {"Key": _RELEASE_KEY}, {"Key": _REPORT_KEY}]}),
        "NoSuchBucket",
    ))


def _role(ctx, iam, name: str, bucket: str) -> str:
    """A Glue job role: the Glue service-role policy plus read and write on the check's bucket."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::\d{{12}}:role/{re.escape(name)}", arn), (
        f"CreateRole returned a malformed Arn {arn!r}")
    managed = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"))
    bucket_access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
        "Resource": f"arn:aws:s3:::{bucket}/placement/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="placement-bucket",
                        PolicyDocument=json.dumps(bucket_access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="placement-bucket"),
        "NoSuchEntity"))
    # fixed-wait: IAM exposes no condition that says a new role is assumable by a service
    time.sleep(10)
    return arn


def _subnet_interfaces(ec2, subnet: str) -> list[dict]:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])
    return [n for page in pages for n in page["NetworkInterfaces"]]


def _end_run(glue, job: str, run_id: str) -> None:
    """Stop the run if it is still going, and wait until it has ended."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _ENDED:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _poll(lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
          lambda s: s in _ENDED, 300, "the job run")


def _drop_run_logs(logs, run_id: str) -> None:
    for group in ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error"):
        try:
            logs.delete_log_stream(logGroupName=group, logStreamName=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """EC2 refuses to delete the security group of a running Glue job's network interface, while
    an unattached group in the same VPC deletes; once Glue releases the interface, it deletes too.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/connection-JDBC-VPC.html
    """
    ec2, glue, s3 = ctx.client("ec2"), ctx.client("glue"), ctx.client("s3")
    iam, logs = ctx.client("iam"), ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-gluesg-")

    _bucket(ctx, s3, name)
    role = _role(ctx, iam, name, name)
    vpc, subnet, sg, zone = _network(ctx, ec2, name)
    spare = ec2.create_security_group(
        GroupName=f"{name}-spare", Description="sim2real unattached twin group", VpcId=vpc,
        TagSpecifications=_tag_spec("security-group", f"{name}-spare"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=spare),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", spare), "CreateSecurityGroup returned a malformed GroupId"

    glue.create_connection(
        ConnectionInput={
            "Name": name, "ConnectionType": "NETWORK", "ConnectionProperties": {},
            "PhysicalConnectionRequirements": {
                "SubnetId": subnet, "SecurityGroupIdList": [sg], "AvailabilityZone": zone},
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_connection(ConnectionName=name),
                             "EntityNotFoundException"))
    glue.create_job(
        Name=name, Role=role,
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{name}/{_SCRIPT_KEY}"},
        GlueVersion="3.0", MaxCapacity=0.0625, MaxRetries=0, Timeout=12,
        Connections={"Connections": [name]},
        DefaultArguments={"--report_bucket": name, "--release_key": _RELEASE_KEY,
                          "--report_key": _REPORT_KEY, "--report_region": ctx.region},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))
    ctx.on_cleanup(lambda: _poll(lambda: _subnet_interfaces(ec2, subnet), lambda found: not found,
                                 _RELEASE_BUDGET_S, "the job's network interfaces"))

    run_id = glue.start_job_run(JobName=name)["JobRunId"]
    ctx.on_cleanup(lambda: _drop_run_logs(logs, run_id))
    ctx.on_cleanup(lambda: _end_run(glue, name, run_id))
    assert re.fullmatch(r"jr_[0-9a-f]{64}", run_id), "StartJobRun returned a malformed JobRunId"

    def held():
        found = _subnet_interfaces(ec2, subnet)
        if not found:
            state = glue.get_job_run(JobName=name, RunId=run_id)["JobRun"]["JobRunState"]
            assert state not in _ENDED, (
                f"the run reached {state!r} with no interface in the connection subnet")
        return found

    found = _poll(held, bool, min(_INTERFACE_BUDGET_S, ctx.time_left() - 400),
                  "an interface in the connection subnet")
    holders = sorted(sorted(g["GroupId"] for g in n["Groups"]) for n in found)
    assert holders == [[sg]] * len(found), f"the subnet's interfaces carry groups {holders!r}"

    code, message = _refusal(lambda: ec2.delete_security_group(GroupId=sg))
    assert code == "DependencyViolation", (
        f"deleting the group a running job's interface uses answered code {code!r}")
    assert message.startswith("resource sg-") and message.endswith(" has a dependent object"), (
        f"deleting the group a running job's interface uses answered message {message!r}")
    named = re.fullmatch(r"resource (sg-[0-9a-f]+) has a dependent object", message)
    assert named and named.group(1) == sg, (
        f"the refusal names group {named and named.group(1)!r}, not the job's group {sg!r}")
    ec2.delete_security_group(GroupId=spare)
    code, _ = _refusal(lambda: ec2.describe_security_groups(GroupIds=[spare]))
    assert code == "InvalidGroup.NotFound", f"the deleted twin group still reads, answering {code!r}"
    still = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"]
    assert [g["GroupId"] for g in still] == [sg], f"the refused group reads as {still!r}"

    token = str(uuid.uuid4())
    s3.put_object(Bucket=name, Key=_RELEASE_KEY, Body=json.dumps({"token": token}).encode())
    final = _poll(lambda: glue.get_job_run(JobName=name, RunId=run_id)["JobRun"],
                  lambda r: r["JobRunState"] in _ENDED,
                  min(_RUN_BUDGET_S, ctx.time_left() - 400), "the job run")
    assert final["JobRunState"] == "SUCCEEDED", (
        f"the job run ended {final['JobRunState']!r}: {final.get('ErrorMessage')!r}")
    _poll(lambda: _subnet_interfaces(ec2, subnet), lambda left: not left,
          min(_RELEASE_BUDGET_S, ctx.time_left() - 120), "the job's network interfaces")
    ec2.delete_security_group(GroupId=sg)
    code, _ = _refusal(lambda: ec2.describe_security_groups(GroupIds=[sg]))
    assert code == "InvalidGroup.NotFound", (
        f"the released group still reads after its delete, answering {code!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
