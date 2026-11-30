"""endpoint-delete-refused-while-a-replication-config-uses-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-delete-refused-while-a-replication-config-uses-it"
GROUP = "serverless-replication"
SERVICES = ["dms"]

# DMS looks this role up by its fixed name before it manages subnets in a VPC.
_VPC_ROLE = "dms-vpc-role"
_VPC_ROLE_POLICY = "AmazonDMSVPCManagementRole"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "dms.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_MAPPINGS = {
    "rules": [
        {
            "rule-type": "selection",
            "rule-id": "1",
            "rule-name": "orders",
            "object-locator": {"schema-name": "sales", "table-name": "orders"},
            "rule-action": "include",
        }
    ]
}


def _vpc_role_policy_document(ctx) -> str:
    """The statements of the AWS-managed AmazonDMSVPCManagementRole policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Statement1",
                "Effect": "Allow",
                "Action": [
                    "ec2:CreateNetworkInterface",
                    "ec2:DeleteNetworkInterface",
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeDhcpOptions",
                    "ec2:DescribeInternetGateways",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcs",
                    "ec2:ModifyNetworkInterfaceAttribute"
                ],
                "Resource": "*"
            }
        ]
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _dms_arn(ctx, arn: str, kind: str) -> str:
    """``arn`` after asserting it is a DMS ``kind`` ARN in this check's Region and account."""
    shape = rf"arn:aws[a-z-]*:dms:{re.escape(ctx.region)}:{ctx.account}:{kind}:[A-Za-z0-9-]+"
    assert re.fullmatch(shape, arn), f"expected a {kind} ARN of shape {shape}, got {arn!r}"
    return arn


def _masked(refusal: tuple[str, str], arn: str) -> tuple[str, str]:
    """The refusal with ``arn`` in its message replaced by a placeholder, keeping fixed wording."""
    code, message = refusal
    return code, message.replace(arn, "<arn>")


def _wait_gone(read, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundFault; raise if it never does."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s}s after its delete")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _vpc_role(ctx, iam) -> None:
    """Ensure the role DMS resolves by its fixed name to manage VPC subnets exists.

    The name is fixed, so the role is one per account and shared by every concurrent DMS run:
    a create that loses a race is adoption, and the role is deliberately never deleted here.
    """
    try:
        iam.get_role(RoleName=_VPC_ROLE)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.create_role(RoleName=_VPC_ROLE, AssumeRolePolicyDocument=json.dumps(_TRUST))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        return
    iam.put_role_policy(RoleName=_VPC_ROLE, PolicyName=_VPC_ROLE_POLICY,
                        PolicyDocument=_vpc_role_policy_document(ctx))


def _subnet_group(dms, name: str, subnets: list[str]) -> None:
    """Create the subnet group, retrying while a fresh VPC role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            dms.create_replication_subnet_group(
                ReplicationSubnetGroupIdentifier=name,
                ReplicationSubnetGroupDescription="schema conversion subnets",
                SubnetIds=subnets,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedFault" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _endpoint(ctx, dms, kind: str, host: str, tag) -> str:
    """A PostgreSQL endpoint record; nothing dials it until replication starts."""
    arn = dms.create_endpoint(
        EndpointIdentifier=ctx.unique_name(f"sim2real-behav-dms-{kind}-"),
        EndpointType=kind,
        EngineName="postgres",
        ServerName=host,
        Port=5432,
        DatabaseName="sales",
        Username="migrator",
        Password="not-a-real-password-1",
        Tags=tag,
    )["Endpoint"]["EndpointArn"]

    # Nothing waits on an endpoint's delete, so cleanup only issues it.
    ctx.on_cleanup(
        _teardown(lambda a=arn: dms.delete_endpoint(EndpointArn=a), "ResourceNotFoundFault")
    )
    return _dms_arn(ctx, arn, "endpoint")


def _endpoint_arns(dms, arn: str) -> list[str]:
    """The endpoint ARNs a filtered describe returns for ``arn``."""
    found = dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])
    return [e["EndpointArn"] for e in found["Endpoints"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An endpoint a serverless replication config references cannot be deleted; once the config
    is deleted and gone, the same delete succeeds, the endpoint stops resolving and a second
    delete of it is refused as not found.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DeleteEndpoint.html
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    zones = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "zone-type", "Values": ["availability-zone"]},
                {"Name": "state", "Values": ["available"]},
            ]
        )["AvailabilityZones"]
    ][:2]
    assert len(zones) == 2, f"needed two available zones in {ctx.region}, got {zones!r}"

    _vpc_role(ctx, iam)
    vpc = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.74.{i + 1}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(sid)

    group = ctx.unique_name("sim2real-behav-dms-sg-")
    _subnet_group(dms, group, subnets)
    ctx.on_cleanup(
        _teardown(
            lambda: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=group),
            "ResourceNotFoundFault",
        )
    )

    source = _endpoint(ctx, dms, "source", "orders-source.example.com", tag)
    target = _endpoint(ctx, dms, "target", "orders-target.example.com", tag)

    config_id = ctx.unique_name("sim2real-behav-dms-rc-")
    config_arn = dms.create_replication_config(
        ReplicationConfigIdentifier=config_id,
        SourceEndpointArn=source,
        TargetEndpointArn=target,
        ComputeConfig={"ReplicationSubnetGroupId": group, "MaxCapacityUnits": 2},
        ReplicationType="full-load",
        TableMappings=json.dumps(_MAPPINGS),
        Tags=tag,
    )["ReplicationConfig"]["ReplicationConfigArn"]

    def _describe_config():
        return dms.describe_replication_configs(
            Filters=[{"Name": "replication-config-arn", "Values": [config_arn]}]
        )

    def _drop_config(a=config_arn, budget_s: float = 240.0) -> None:
        dms.delete_replication_config(ReplicationConfigArn=a)
        _wait_gone(_describe_config, "the replication config", budget_s)

    # The endpoints and subnet group are released only once the config is gone; a short wait
    # keeps the whole cleanup chain inside its budget.
    ctx.on_cleanup(_teardown(lambda: _drop_config(budget_s=40.0), "ResourceNotFoundFault"))
    _dms_arn(ctx, config_arn, "replication-config")

    configs = _describe_config()["ReplicationConfigs"]
    seen = [
        (c["ReplicationConfigIdentifier"], c["SourceEndpointArn"], c["TargetEndpointArn"])
        for c in configs
    ]
    assert seen == [(config_id, source, target)], (
        f"the replication config read back as {seen!r}, expected one naming both endpoints"
    )

    in_use = _masked(_refusal(lambda: dms.delete_endpoint(EndpointArn=source)), source)
    expected = (
        "InvalidResourceStateFault",
        "Endpoint '<arn>' is part of one or more ReplicationConfigs.",
    )
    assert in_use == expected, (
        f"deleting an endpoint a config uses gave {in_use!r}, expected {expected!r}"
    )
    assert _endpoint_arns(dms, source) == [source], (
        f"the refused endpoint no longer reads back: {_endpoint_arns(dms, source)!r}"
    )

    _drop_config()
    gone = _refusal(_describe_config)
    no_config = ("ResourceNotFoundFault", "No replication configs found matching provided filters")
    assert gone == no_config, f"reading the deleted config gave {gone!r}, expected {no_config!r}"

    dms.delete_endpoint(EndpointArn=source)
    dms.delete_endpoint(EndpointArn=target)
    for arn in (source, target):
        _wait_gone(
            lambda a=arn: dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [a]}]),
            "a released endpoint",
        )
    missing = _refusal(lambda: _endpoint_arns(dms, source))
    no_endpoint = ("ResourceNotFoundFault", "No Endpoints found matching provided filters")
    assert missing == no_endpoint, (
        f"reading the deleted endpoint gave {missing!r}, expected {no_endpoint!r}"
    )
    again = _masked(_refusal(lambda: dms.delete_endpoint(EndpointArn=source)), source)
    dead = ("ResourceNotFoundFault", "Endpoint for <arn> not found.")
    assert again == dead, f"deleting the deleted endpoint again gave {again!r}, expected {dead!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
