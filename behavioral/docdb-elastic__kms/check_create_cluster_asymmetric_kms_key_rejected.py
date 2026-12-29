"""create-cluster-asymmetric-kms-key-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-cluster-asymmetric-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["docdb-elastic", "kms"]

_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDRS = ("10.71.1.0/24", "10.71.2.0/24")
_PLAINTEXT = b"elastic cluster key probe"
_REQUEST_ID = re.compile(r"Request ID: [0-9a-f-]+;")


def _guard(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion in 7 days; an already-pending key is accepted only once read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_when_detached(ec2, delete, subnet_ids, budget_s: float = 900.0) -> None:
    """Wait until no network interface sits in the subnets, then delete; retries back off and stop."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": list(subnet_ids)}]
        )["NetworkInterfaces"]
        if not enis:
            try:
                delete()
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation":
                    raise
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    raise AssertionError(f"subnets {subnet_ids!r} still held network interfaces; not deleted")


def _private_network(ctx, ec2, name: str):
    """A VPC with two subnets in two available zones and a security group admitting nothing."""
    tag_spec = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}
    ]
    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_guard(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"expected at least two available zones, got {zones!r}"
    subnet_ids = []
    for zone, cidr in zip(zones[:2], _SUBNET_CIDRS):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone, TagSpecifications=tag_spec("subnet")
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=subnet_id: _delete_when_detached(
                ec2, _guard(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"), [s]
            )
        )
        subnet_ids.append(subnet_id)
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real elastic cluster group", VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        lambda g=group_id: _delete_when_detached(
            ec2, _guard(lambda: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"),
            subnet_ids,
        )
    )
    return subnet_ids, group_id


def _drop_cluster(client, cluster_arn: str, budget_s: float = 1500.0) -> None:
    """Delete a cluster and poll until GetCluster answers not-found; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = client.get_cluster(clusterArn=cluster_arn)["cluster"]["status"]
            if status != "DELETING":
                client.delete_cluster(clusterArn=cluster_arn)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ValidationException"):
                raise
        if time.monotonic() > deadline:
            raise AssertionError("cluster still present at the teardown deadline")
        time.sleep(2)


def _cluster_names(client) -> set:
    names, token = set(), None
    while True:
        page = client.list_clusters(**({"nextToken": token} if token else {}))
        names.update(c["clusterName"] for c in page.get("clusters", []))
        token = page.get("nextToken")
        if not token:
            return names


def _grants(kms, key_id: str) -> list:
    grants, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_id, **({"Marker": marker} if marker else {}))
        grants.extend(page["Grants"])
        marker = page.get("NextMarker")
        if not page.get("Truncated"):
            return grants


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster naming an asymmetric KMS key is refused: elastic clusters encrypt only with a
    symmetric key, no cluster appears and the key gains no grant, while the key itself stays usable.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    elastic = ctx.client("docdb-elastic")
    name = ctx.unique_name("sim2real-xsvc-asym-")

    key_arn = kms.create_key(
        KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT", Description=f"{name} asymmetric",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))
    subnet_ids, group_id = _private_network(ctx, ec2, name)

    # The key works for what it is: an asymmetric RSA round trip succeeds.
    meta = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert (meta["KeySpec"], meta["KeyState"]) == ("RSA_2048", "Enabled"), (
        f"expected an enabled RSA_2048 key, got {(meta['KeySpec'], meta['KeyState'])!r}"
    )
    blob = kms.encrypt(KeyId=key_arn, Plaintext=_PLAINTEXT,
                       EncryptionAlgorithm="RSAES_OAEP_SHA_256")["CiphertextBlob"]
    back = kms.decrypt(KeyId=key_arn, CiphertextBlob=blob,
                       EncryptionAlgorithm="RSAES_OAEP_SHA_256")["Plaintext"]
    assert back == _PLAINTEXT, f"RSA round trip returned {back!r}"

    try:
        created = elastic.create_cluster(
            clusterName=name, authType="PLAIN_TEXT", adminUserName="sim2realowner",
            adminUserPassword="Sim2realProbe4Key", shardCapacity=2, shardCount=1,
            shardInstanceCount=1, subnetIds=subnet_ids, vpcSecurityGroupIds=[group_id],
            kmsKeyId=key_arn, tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        # The KMS request id inside the message differs per call; every other character is graded.
        got = (err["Code"], _REQUEST_ID.sub("Request ID: <id>;", err.get("Message") or ""))
    else:
        arn = created["cluster"]["clusterArn"]
        ctx.on_cleanup(lambda a=arn: _drop_cluster(elastic, a))
        raise AssertionError(f"CreateCluster accepted an asymmetric key: {created['cluster']['status']!r}")

    want = (
        "ValidationException",
        "You cannot generate a data key with an asymmetric CMK (Service: AWSKMS; Status Code: 400; "
        "Error Code: InvalidKeyUsageException; Request ID: <id>; Proxy: null)",
    )
    assert got == want, f"expected {want!r}, got {got!r}"

    names = _cluster_names(elastic)
    assert name.lower() not in names, f"refused cluster {name.lower()!r} is listed"
    grants = _grants(kms, key_arn)
    assert grants == [], f"expected no grant on the refused key, got {len(grants)} grant(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
