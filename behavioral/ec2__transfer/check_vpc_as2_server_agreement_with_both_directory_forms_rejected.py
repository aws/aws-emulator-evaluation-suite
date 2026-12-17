"""vpc-as2-server-agreement-with-both-directory-forms-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-as2-server-agreement-with-both-directory-forms-rejected"
GROUP = "validation"
SERVICES = ["ec2", "transfer"]

_CIDR = "10.73.0.0/16"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _server_gone(transfer, server_id: str) -> bool:
    try:
        transfer.describe_server(ServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _endpoint_gone(ec2, vpc_id: str) -> bool:
    eps = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    return all(e["State"].lower() == "deleted" for e in eps["VpcEndpoints"])


def _delete_server(ec2, transfer, server_id: str, vpc_id: str) -> None:
    """Delete the server, then wait until it and the endpoint it placed in the VPC are gone."""
    try:
        transfer.delete_server(ServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _server_gone(transfer, server_id), bool, "server deletion", 900.0)
    _until(lambda: _endpoint_gone(ec2, vpc_id), bool, "the server's VPC endpoint deletion", 900.0)


def _delete_network(ec2, vpc_id: str, subnet_id: str) -> None:
    """Delete the subnet once no interface remains in it, then the VPC."""
    _until(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: not enis, "the subnet's network interfaces", 600.0,
    )
    _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")()
    _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")()


def _delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AS2 server placed in the check's VPC takes an agreement with BaseDirectory, but
    CreateAgreement naming BaseDirectory and CustomDirectories together is refused and creates none.

    Reference: https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateAgreement.html"""
    ec2 = ctx.client("ec2")
    transfer = ctx.client("transfer")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    service = f"com.amazonaws.{ctx.region}.transfer.server"
    offered = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    assert [d["ServiceName"] for d in offered] == [service], f"endpoint services {offered!r}"
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered[0]["AvailabilityZones"])
    assert zones, f"no available zone offers {service!r}: {offered[0]['AvailabilityZones']!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_network(ec2, vpc_id, subnet_id))

    bucket = ctx.unique_name("sim2real-xsvc-as2-").lower()
    # S3 takes no LocationConstraint for a bucket in us-east-1.
    s3.create_bucket(Bucket=bucket, **(
        {} if ctx.region == "us-east-1"
        else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}))
    ctx.on_cleanup(_teardown(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-xsvc-as2-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "transfer.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="as2-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="as2-bucket"), "NoSuchEntity"))

    server_id = transfer.create_server(
        Protocols=["AS2"], ProtocolDetails={"As2Transports": ["HTTP"]}, Domain="S3",
        EndpointType="VPC", EndpointDetails={"VpcId": vpc_id, "SubnetIds": [subnet_id]},
        Tags=tag,
    )["ServerId"]
    ctx.on_cleanup(lambda: _delete_server(ec2, transfer, server_id, vpc_id), holds_earlier=True)
    assert re.fullmatch(r"s-[0-9a-f]{17}", server_id), f"server id {server_id!r}"
    server = _until(lambda: transfer.describe_server(ServerId=server_id)["Server"],
                    lambda s: s["State"] == "ONLINE", "the AS2 server",
                    _cap(ctx, 900.0))
    assert server["State"] == "ONLINE", f"the AS2 server ended {server['State']!r}"

    # The endpoint Transfer reports is one EC2 holds in the check's VPC and subnet.
    endpoint_id = server["EndpointDetails"]["VpcEndpointId"]
    endpoint = _until(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda e: e["State"].lower() == "available", "the server's VPC endpoint",
        _cap(ctx, 600.0),
    )
    assert endpoint["VpcId"] == vpc_id, (
        f"EC2 places the server's endpoint {endpoint_id!r} in another VPC"
    )
    assert subnet_id in endpoint["SubnetIds"], (
        f"the server's endpoint lists {len(endpoint['SubnetIds'])} subnets, none the check's"
    )
    # Transfer serves each server from a cell of its endpoint service.
    assert re.fullmatch(rf"{re.escape(service)}\.c-[0-9]+", endpoint["ServiceName"]), (
        f"the server's endpoint serves {endpoint['ServiceName']!r}"
    )

    profiles = []
    for kind in ("LOCAL", "PARTNER"):
        pid = transfer.create_profile(
            As2Id=ctx.unique_name(f"SIM2REAL{kind}").replace("-", "").upper(),
            ProfileType=kind, Tags=tag,
        )["ProfileId"]
        ctx.on_cleanup(_teardown(lambda p=pid: transfer.delete_profile(ProfileId=p),
                                 "ResourceNotFoundException"))
        profiles.append(pid)

    base = f"/{bucket}/inbound"
    custom = {
        "FailedFilesDirectory": f"/{bucket}/failed",
        "MdnFilesDirectory": f"/{bucket}/mdn",
        "PayloadFilesDirectory": f"/{bucket}/payload",
        "StatusFilesDirectory": f"/{bucket}/status",
        "TemporaryFilesDirectory": f"/{bucket}/tmp",
    }
    common = {"ServerId": server_id, "LocalProfileId": profiles[0],
              "PartnerProfileId": profiles[1], "AccessRole": role_arn, "Status": "INACTIVE"}

    code, msg = _refusal(lambda: transfer.create_agreement(
        **common, BaseDirectory=base, CustomDirectories=custom, Tags=tag))
    assert (code, msg) == (
        "InvalidRequestException",
        f"Both BaseDirectory and CustomDirectories are configured. BaseDirectory: {base}, "
        "CustomDirectories: CustomDirectoriesType("
        f"failedFilesDirectory={custom['FailedFilesDirectory']}, "
        f"mdnFilesDirectory={custom['MdnFilesDirectory']}, "
        f"payloadFilesDirectory={custom['PayloadFilesDirectory']}, "
        f"statusFilesDirectory={custom['StatusFilesDirectory']}, "
        f"temporaryFilesDirectory={custom['TemporaryFilesDirectory']})",
    ), (
        f"CreateAgreement with both directory forms answered {(code, msg)!r}"
    )
    listed = transfer.list_agreements(ServerId=server_id)["Agreements"]
    assert listed == [], f"the refused CreateAgreement left agreements {listed!r}"

    # Control: the same agreement with BaseDirectory alone is created on that server.
    agreement_id = transfer.create_agreement(**common, BaseDirectory=base, Tags=tag)["AgreementId"]
    ctx.on_cleanup(_teardown(
        lambda: transfer.delete_agreement(AgreementId=agreement_id, ServerId=server_id),
        "ResourceNotFoundException"))
    got = transfer.describe_agreement(AgreementId=agreement_id, ServerId=server_id)["Agreement"]
    assert (got["BaseDirectory"], got.get("CustomDirectories")) == (base, None), (
        f"the created agreement reads back directories {got.get('BaseDirectory')!r}, "
        f"{got.get('CustomDirectories')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
