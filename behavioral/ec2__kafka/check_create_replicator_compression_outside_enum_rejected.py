"""create-replicator-compression-outside-enum-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-replicator-compression-outside-enum-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2", "kafka"]

# The five compression codecs the replication flow documents for the target cluster.
_CODECS = ["NONE", "GZIP", "SNAPPY", "LZ4", "ZSTD"]
_DUPLICATE_CLUSTERS = (
    "Kafka cluster list contains duplicate cluster ARNs. "
    "Please ensure all the cluster ARNs are unique."
)
_UNPARSEABLE = "Invalid request body"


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


def _remove_replicators_named(kafka, name: str, budget_s: float) -> None:
    """Delete any replicator carrying ``name`` and wait until each one is gone."""
    arns = [
        r["ReplicatorArn"]
        for page in kafka.get_paginator("list_replicators").paginate(ReplicatorNameFilter=name)
        for r in page.get("Replicators", [])
        if r["ReplicatorName"] == name
    ]
    for arn in arns:
        _teardown(lambda a=arn: kafka.delete_replicator(ReplicatorArn=a), "NotFoundException")()
    deadline = time.monotonic() + budget_s
    for arn in arns:
        while True:
            try:
                kafka.describe_replicator(ReplicatorArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    break
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"a replicator named {name!r} was still present after {budget_s}s")
            time.sleep(2)


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"CreateReplicator was expected to be refused but returned {result!r}")


def _two_zones(ec2) -> list[str]:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the Region lists fewer than two available zones: {zones!r}"
    return zones[:2]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """targetCompressionType takes only NONE, GZIP, SNAPPY, LZ4 or ZSTD in upper case: any other
    codec or spelling fails request parsing with BadRequestException, while each listed codec
    parses and the same request is refused only because it names one cluster twice.
    """
    ec2 = ctx.client("ec2")
    kafka = ctx.client("kafka")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    subnet_ids = []
    for index, zone in enumerate(_two_zones(ec2)):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.73.{index * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnet_ids.append(subnet_id)

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-replsg-"),
        Description="sim2real replicator client security group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )
    group_id = group["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    partition = group["SecurityGroupArn"].split(":")[1]

    name = ctx.unique_name("sim2real-xsvc-codec-")
    # Every request below is built to be refused; should one be accepted, its replicator is removed.
    ctx.on_cleanup(lambda: _remove_replicators_named(kafka, name, 600.0))
    cluster_arn = (
        f"arn:{partition}:kafka:{ctx.region}:{ctx.account}:cluster/{name}-src/{uuid.uuid4()}"
    )
    vpc_config = {"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]}

    def create(codec: str):
        return lambda: kafka.create_replicator(
            ReplicatorName=name,
            ServiceExecutionRoleArn=f"arn:{partition}:iam::{ctx.account}:role/{name}-exec",
            KafkaClusters=[
                {"AmazonMskCluster": {"MskClusterArn": cluster_arn}, "VpcConfig": vpc_config},
                {"AmazonMskCluster": {"MskClusterArn": cluster_arn}, "VpcConfig": vpc_config},
            ],
            ReplicationInfoList=[
                {
                    "SourceKafkaClusterArn": cluster_arn,
                    "TargetKafkaClusterArn": cluster_arn,
                    "TargetCompressionType": codec,
                    "TopicReplication": {"TopicsToReplicate": ["ledger.*"]},
                    "ConsumerGroupReplication": {"ConsumerGroupsToReplicate": ["audit-.*"]},
                }
            ],
            Tags={"sim2real": CHECK},
        )

    for codec in _CODECS:
        got = _refusal(create(codec))
        assert got == (400, "BadRequestException", _DUPLICATE_CLUSTERS), (
            f"codec {codec!r} should parse and reach the duplicate-cluster refusal; got {got!r}"
        )

    for codec in ("BROTLI", "none"):
        got = _refusal(create(codec))
        assert got == (400, "BadRequestException", _UNPARSEABLE), (
            f"codec {codec!r} is outside the documented set; got {got!r}"
        )

    listed = [
        r["ReplicatorName"]
        for page in kafka.get_paginator("list_replicators").paginate(ReplicatorNameFilter=name)
        for r in page.get("Replicators", [])
    ]
    assert name not in listed, f"a refused request left a replicator behind: {listed!r}"

    interfaces = ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": subnet_ids}]
    )["NetworkInterfaces"]
    assert interfaces == [], (
        f"refused requests placed {len(interfaces)} network interface(s) in the client subnets"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
