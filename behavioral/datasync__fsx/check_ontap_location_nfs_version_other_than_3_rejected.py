"""ontap-location-nfs-version-other-than-3-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ontap-location-nfs-version-other-than-3-rejected"
GROUP = "locations"
SERVICES = ["datasync", "fsx"]

_CIDR = "10.74.0.0/16"
_NFS4_REFUSAL = (
    "Invalid parameter: DataSync currently does not support NFSv4 for FSx ONTAP transfers."
)


def _gone_on(undo, *codes):
    """Run ``undo``; only the resource's own not-found codes mean it was already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _locations(ds):
    """``{ARN: URI}`` of every DataSync location in the Region, across all pages."""
    found = {}
    for page in ds.get_paginator("list_locations").paginate():
        found.update({loc["LocationArn"]: loc["LocationUri"] for loc in page["Locations"]})
    return found


def _created_here(ds, arn, uri, svm_id, name):
    """Whether a location that appeared names the refused SVM or carries this run's tag."""
    if svm_id in uri:
        return True
    tags = ds.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {"Key": "sim2real", "Value": name} in tags


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An FSx for ONTAP location over NFS accepts only NFS version 3: 4.1, 4.0 and AUTOMATIC are
    refused before the storage virtual machine is looked up, which the NFS3 neighbour reaches.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-ontap-location.html
    """
    ec2, fsx, ds = ctx.client("ec2"), ctx.client("fsx"), ctx.client("datasync")
    name = ctx.unique_name("sim2real-xsvc-ontapver")
    tagged = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagged}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_on(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"VPC id has an undocumented form: {vpc_id!r}")
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real ONTAP location security group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tagged}])
    sg_id = sg["GroupId"]
    ctx.on_cleanup(_gone_on(lambda: ec2.delete_security_group(GroupId=sg_id),
                            "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), (
        f"security group id has an undocumented form: {sg_id!r}")
    partition = sg["SecurityGroupArn"].split(":")[1]
    sg_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:security-group/{sg_id}"
    assert sg["SecurityGroupArn"] == sg_arn, (
        f"security group ARN {sg['SecurityGroupArn']!r} is not {sg_arn!r}")

    fs_id = "fs-" + uuid.uuid4().hex[:17]
    svm_id = "svm-" + uuid.uuid4().hex[:17]
    svm_arn = f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:storage-virtual-machine/{fs_id}/{svm_id}"
    code, msg = _refusal(lambda: fsx.describe_storage_virtual_machines(
        StorageVirtualMachineIds=[svm_id]))
    assert code == "StorageVirtualMachineNotFound", f"absent SVM described as {code!r}: {msg!r}"

    before = set(_locations(ds))

    def create(version):
        arn = ds.create_location_fsx_ontap(
            StorageVirtualMachineArn=svm_arn, SecurityGroupArns=[sg_arn],
            Protocol={"NFS": {"MountOptions": {"Version": version}}},
            Tags=[{"Key": "sim2real", "Value": name}])["LocationArn"]
        ctx.on_cleanup(lambda: ds.delete_location(LocationArn=arn))
        return arn

    for version in ("NFS4_1", "NFS4_0", "AUTOMATIC"):
        code, msg = _refusal(lambda v=version: create(v))
        assert (code, msg) == ("InvalidRequestException", _NFS4_REFUSAL), (
            f"ONTAP location with NFS version {version} answered {code!r}: {msg!r}")
    # The NFS3 neighbour passes the version rule and is refused only for the absent SVM.
    code, msg = _refusal(lambda: create("NFS3"))
    want = f"Invalid FSx for ONTAP SVM, ARN:{svm_arn}, reason: FSx for ONTAP SVM doesn't exist"
    assert (code, msg) == ("InvalidRequestException", want), (
        f"ONTAP location with NFS version NFS3 answered {code!r}: {msg!r}")
    leaked = [arn for arn, uri in _locations(ds).items()
              if arn not in before and _created_here(ds, arn, uri, svm_id, name)]
    assert not leaked, f"{len(leaked)} location(s) appeared after the refused requests"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
