"""network-connection-job-runs-on-an-interface-in-its-subnet."""
from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-connection-job-runs-on-an-interface-in-its-subnet"
GROUP = "connection"
SERVICES = ["ec2", "glue"]

VPC_CIDR = "10.71.0.0/16"
SUBNET_CIDR = "10.71.8.0/24"
REPORT_WAIT_S = 600
RUN_WAIT_S = 900
RELEASE_WAIT_S = 900
STOP_WAIT_S = 300

# The job writes one object, then holds its run open until the release key appears, so the
# interface Glue attached is still in place while EC2 is read.
_SCRIPT = """
import sys, time
import boto3
from awsglue.utils import getResolvedOptions

opts = getResolvedOptions(sys.argv, ["bucket", "report_key", "release_key", "region"])
s3 = boto3.client("s3", region_name=opts["region"])
s3.put_object(Bucket=opts["bucket"], Key=opts["report_key"], Body=b"written-from-the-job")
stop = time.time() + 600
while time.time() < stop:
    try:
        s3.head_object(Bucket=opts["bucket"], Key=opts["release_key"])
        break
    except Exception:
        time.sleep(2)
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _subnet_interfaces(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )
    return [eni for page in pages for eni in page["NetworkInterfaces"]]


def _wait_interfaces_gone(ec2, subnet_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        left = _subnet_interfaces(ec2, subnet_id)
        if not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(left)} interface(s) still in the subnet after {budget_s:.0f}s: "
                f"{[e['Status'] for e in left]!r}"
            )
        time.sleep(2)


def _report(s3, glue, bucket: str, key: str, job: str, run_id: str, budget_s: float) -> bytes:
    """The job's address report, failing as soon as the run ends without writing one."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey":
                raise
        jr = _run_state(glue, job, run_id)
        if jr["JobRunState"] not in ("STARTING", "RUNNING", "WAITING"):
            raise AssertionError(
                f"job run ended {jr['JobRunState']!r} with no report: {jr.get('ErrorMessage')!r}"
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"the job wrote no address report within {budget_s:.0f}s")
        time.sleep(2)


def _run_state(glue, job: str, run_id: str) -> dict:
    return glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]


def _wait_run_done(glue, job: str, run_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        jr = _run_state(glue, job, run_id)
        if jr["JobRunState"] in ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"):
            return jr
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {jr['JobRunState']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stop_run(glue, s3, bucket: str, release_key: str, job: str, run_id: str) -> None:
    s3.put_object(Bucket=bucket, Key=release_key, Body=b"release")
    if _run_state(glue, job, run_id)["JobRunState"] in ("STARTING", "RUNNING", "WAITING"):
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _wait_run_done(glue, job, run_id, STOP_WAIT_S)


def _create_role(iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]


def _role_policy(bucket: str, connection: str, region: str, account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["glue:GetConnection"],
             "Resource": [f"arn:aws:glue:{region}:{account}:catalog",
                          f"arn:aws:glue:{region}:{account}:connection/{connection}"]},
            {"Effect": "Allow",
             "Action": ["ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface",
                        "ec2:DescribeNetworkInterfaces", "ec2:DescribeVpcEndpoints",
                        "ec2:DescribeRouteTables", "ec2:DescribeSubnets",
                        "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs",
                        "ec2:DescribeVpcAttribute", "ec2:CreateTags", "ec2:DeleteTags"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{region}:{account}:log-group:/aws-glue/*"},
        ],
    })


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A job on a NETWORK connection holds an in-use interface Glue places in the connection's
    subnet with its security group, its S3 writes leave through that VPC's gateway endpoint, and
    the interface is released after the run ends.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/start-connecting.html
    """
    ec2 = ctx.client("ec2")
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-gnet-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key="script/report.py", Body=_SCRIPT.encode())

    connection = ctx.unique_name("sim2real-xsvc-gnet-")
    role = ctx.unique_name("sim2real-xsvc-gnet-")
    role_arn = _create_role(iam, role)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="network-job",
                        PolicyDocument=_role_policy(bucket, connection, ctx.region, ctx.account))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="network-job"), "NoSuchEntity"
    ))

    vpc = ec2.create_vpc(
        CidrBlock=VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    zone = zones[0]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-gnet-"), Description="sim2real glue network job",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    # Glue requires a rule that admits all TCP from the group itself.
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535,
                        "UserIdGroupPairs": [{"GroupId": sg}]}],
    )
    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    endpoint = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName=f"com.amazonaws.{ctx.region}.s3", VpcEndpointType="Gateway",
        RouteTableIds=[main_rt],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": tag}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint]), "InvalidVpcEndpointId.NotFound"
    ))
    # Objects under out/ may be written only through this VPC's gateway endpoint.
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/out/*",
            "Condition": {"StringNotEquals": {"aws:SourceVpce": endpoint}},
        }],
    }))
    try:
        s3.put_object(Bucket=bucket, Key="out/from-outside", Body=b"outside")
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError("a write under out/ from outside the VPC was accepted")
    # The caller and the object sit between the message's fixed opening and its fixed close.
    message = err["Message"]
    assert (
        err["Code"] == "AccessDenied"
        and message.startswith("User: ")
        and " is not authorized to perform: s3:PutObject on resource: " in message
        and message.endswith(" with an explicit deny in a resource-based policy")
    ), f"a write from outside the VPC was refused with {err['Code']!r}: {message!r}"

    # Glue deletes its interfaces after the run; the group and subnet go only once they are gone.
    ctx.on_cleanup(lambda: _wait_interfaces_gone(ec2, subnet, STOP_WAIT_S))

    glue.create_connection(
        ConnectionInput={
            "Name": connection, "ConnectionType": "NETWORK", "ConnectionProperties": {},
            "PhysicalConnectionRequirements": {
                "SubnetId": subnet, "SecurityGroupIdList": [sg], "AvailabilityZone": zone,
            },
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_connection(ConnectionName=connection), "EntityNotFoundException"
    ))

    job = ctx.unique_name("sim2real-xsvc-gnet-")
    glue.create_job(
        Name=job, Role=role_arn, GlueVersion="3.0", MaxCapacity=0.0625, Timeout=15,
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/script/report.py"},
        Connections={"Connections": [connection]},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    # fixed-wait: a new role's trust and inline policy become usable with no observable signal.
    time.sleep(10)
    run_id = glue.start_job_run(
        JobName=job,
        Arguments={"--bucket": bucket, "--report_key": "out/from-the-job",
                   "--release_key": "ctl/release", "--region": ctx.region},
    )["JobRunId"]
    ctx.on_cleanup(lambda: _stop_run(glue, s3, bucket, "ctl/release", job, run_id))

    body = _report(s3, glue, bucket, "out/from-the-job", job, run_id, _budget_s(ctx, REPORT_WAIT_S))
    assert body == b"written-from-the-job", f"the job's object holds {body[:60]!r}"

    net = ipaddress.ip_network(SUBNET_CIDR)
    enis = _subnet_interfaces(ec2, subnet)
    assert len(enis) == 1, f"EC2 lists {len(enis)} interface(s) in the subnet while the job runs"
    eni = enis[0]
    offset = int(ipaddress.ip_address(eni["PrivateIpAddress"])) - int(net.network_address)
    assert 4 <= offset < net.num_addresses - 1, (
        f"the interface's address sits at offset {offset} of the subnet, outside its usable range"
    )
    assert [g["GroupId"] for g in eni["Groups"]] == [sg], (
        f"the interface carries {len(eni['Groups'])} group(s), not exactly the connection's group"
    )
    assert eni["AvailabilityZone"] == zone and eni["VpcId"] == vpc, (
        f"the interface is in zone {eni['AvailabilityZone']!r}, expected {zone!r}"
    )
    assert eni["Status"] == "in-use", f"the job's interface is {eni['Status']!r}, expected 'in-use'"

    s3.put_object(Bucket=bucket, Key="ctl/release", Body=b"release")
    final = _wait_run_done(glue, job, run_id, _budget_s(ctx, RUN_WAIT_S))
    assert final["JobRunState"] == "SUCCEEDED", (
        f"job run ended {final['JobRunState']!r}: {final.get('ErrorMessage')!r}"
    )
    _wait_interfaces_gone(ec2, subnet, _budget_s(ctx, RELEASE_WAIT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
