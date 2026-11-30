"""non-default-vpc-applies-dns-support-but-not-dns-hostnames."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "non-default-vpc-applies-dns-support-but-not-dns-hostnames"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC created with InstanceTenancy='dedicated' still gets the service's asymmetric DNS
    defaults — enableDnsSupport true, enableDnsHostnames false — and the same IsDefault=false
    and default security group as an ordinary VPC: tenancy does not move these defaults."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        InstanceTenancy="dedicated",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"},
                                     {"Key": "Name", "Value": ctx.unique_name("sim2real-scn-vpc-")}]}],
    )["Vpc"]
    vid = vpc["VpcId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=vid))

    assert vpc["IsDefault"] is False, (
        f"a VPC created by CreateVpc is never the account's default; CreateVpc reported "
        f"IsDefault={vpc['IsDefault']!r}"
    )
    assert vpc["InstanceTenancy"] == "dedicated", (
        f"the explicit InstanceTenancy='dedicated' must be echoed rather than overridden by the "
        f"service default; got {vpc['InstanceTenancy']!r}"
    )
    assoc = vpc["CidrBlockAssociationSet"]
    assert len(assoc) == 1, (
        f"one declared CIDR becomes exactly one association; got {assoc!r}"
    )
    assert assoc[0]["CidrBlock"] == "10.0.0.0/16", (
        f"the declared CIDR must survive into the association set; got {assoc[0]['CidrBlock']!r}"
    )
    assert assoc[0]["CidrBlockState"]["State"] == "associated", (
        f"CidrBlockState stays a nested map reporting 'associated'; got "
        f"{assoc[0]['CidrBlockState']!r}"
    )

    support = ec2.describe_vpc_attribute(VpcId=vid, Attribute="enableDnsSupport")
    assert support["EnableDnsSupport"]["Value"] is True, (
        f"enableDnsSupport defaults to true regardless of InstanceTenancy; got "
        f"{support['EnableDnsSupport']!r}"
    )
    hostnames = ec2.describe_vpc_attribute(VpcId=vid, Attribute="enableDnsHostnames")
    assert hostnames["EnableDnsHostnames"]["Value"] is False, (
        f"a dedicated-tenancy VPC gets the SAME enableDnsHostnames=false default as a "
        f"default-tenancy one — tenancy does not move the DNS asymmetry; got "
        f"{hostnames['EnableDnsHostnames']!r}"
    )

    # DescribeVpcs reads IsDefault back as false for the new VPC, not only CreateVpc's echo.
    described = ec2.describe_vpcs(VpcIds=[vid])["Vpcs"]
    assert [v["IsDefault"] for v in described] == [False], (
        f"DescribeVpcs must report the new VPC {vid!r} with IsDefault=false; got {described!r}"
    )

    # EC2 creates a default security group for every VPC, dedicated tenancy included.
    groups = []
    for page in ec2.get_paginator("describe_security_groups").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vid]}]):
        groups.extend(page["SecurityGroups"])
    assert [g["GroupName"] for g in groups] == ["default"], (
        f"a fresh VPC carries exactly one service-created group named 'default'; got "
        f"{[g['GroupName'] for g in groups]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
