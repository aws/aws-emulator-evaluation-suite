"""albos-single-node-vpc-domain-given-both-private-subnets-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-single-node-vpc-domain-given-both-private-subnets-rejected"
GROUP = "validation"
SERVICES = ["cloudwatch", "ec2", "elbv2", "opensearch"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses a single-node, no-zone-awareness VPC domain given two subnets (both of
    an ALB's) with ValidationException "exactly one subnet" and creates nothing; the identical
    request naming one subnet is accepted and places the domain in that subnet's VPC.
    """
    ec2, osc = ctx.client("ec2"), ctx.client("opensearch")
    # Default-VPC subnets: the refusal depends only on the subnet count, and the accepted twin's
    # ENIs then never block a VPC delete.
    vpc, subnets, sg = _default_network(ec2, ctx=ctx)
    zones = {s["AvailabilityZone"] for s in subnets}
    assert len(subnets) == 2 and len(zones) == 2 and {s["VpcId"] for s in subnets} == {vpc}, (
        f"the two subnets should be in two zones of one VPC, read {subnets!r}")
    ids = [s["SubnetId"] for s in subnets]
    _ensure_service_linked_role(ctx)

    bad, good = ctx.unique_name("sim2real-ao-"), ctx.unique_name("sim2real-ao-")
    ctx.on_cleanup(lambda: _drop_domain(osc, bad))
    code, msg = _refusal(lambda: osc.create_domain(**_request(ctx, bad, ids, sg)))
    assert code == "ValidationException", (
        f"a single-node domain given two subnets should be ValidationException, got {code!r}: {msg[:200]!r}")
    assert msg == "You must specify exactly one subnet.", (
        f"the refusal should be the exact single-subnet message, it says {msg[:300]!r}")
    absent, absent_msg = _refusal(lambda: osc.describe_domain(DomainName=bad))
    assert absent == "ResourceNotFoundException", f"the refused domain must not exist, DescribeDomain gave {absent!r}"
    assert absent_msg == f"Domain not found: {bad}", (
        f"expected the exact not-found message for {bad!r}, got {absent_msg!r}")
    listed = [d["DomainName"] for d in osc.list_domain_names()["DomainNames"]]
    assert bad not in listed, f"the refused domain must not be listed, ListDomainNames holds {bad!r}"

    # Positive control: the identical request with the first subnet alone.
    ctx.on_cleanup(lambda: _drop_domain(osc, good))
    status = osc.create_domain(**_request(ctx, good, ids[:1], sg))["DomainStatus"]
    assert (status["DomainName"], status["Created"], status["Deleted"]) == (good, True, False), (
        f"the control domain should be created, CreateDomain returned {status!r}")
    got = osc.describe_domain(DomainName=good)["DomainStatus"]["VPCOptions"]
    assert (got["VPCId"], got["SubnetIds"], got["SecurityGroupIds"]) == (vpc, ids[:1], [sg]), (
        f"the control domain should sit in {vpc} on {ids[:1]} with {sg}; DescribeDomain reads {got!r}")


#: The domain shape: OpenSearch 2.11, one t3.small.search data node, 10 GiB gp3, no zone
#: awareness, encryption at rest, HTTPS only.
_SHAPE = {
    "EngineVersion": "OpenSearch_2.11",
    "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1,
                      "ZoneAwarenessEnabled": False, "MultiAZWithStandbyEnabled": False},
    "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
    "EncryptionAtRestOptions": {"Enabled": True},
    "NodeToNodeEncryptionOptions": {"Enabled": True},
    "DomainEndpointOptions": {"EnforceHTTPS": True, "TLSSecurityPolicy": "Policy-Min-TLS-1-2-2019-07"},
}


def _request(ctx, name, subnet_ids, sg):
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "es:*",
        "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        "Condition": {"StringEquals": {"aws:PrincipalAccount": ctx.account}}}]})
    return {**_SHAPE, "DomainName": name, "AccessPolicies": policy,
            "VPCOptions": {"SubnetIds": list(subnet_ids), "SecurityGroupIds": [sg]},
            "TagList": [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]}


def _default_network(ec2, *, ctx):
    """The shared network, its network subnets in the first two zones (sorted), and its default SG."""
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert vpcs, "this check places its domains in the region's shared network; none exists"
    vpc = vpcs[0]["VpcId"]
    subs = sorted(ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"],
                  key=lambda s: s["AvailabilityZone"])
    assert len(subs) >= 2, f"the shared network {vpc} needs network subnets in two zones, has {len(subs)}"
    sg = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                               {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert sg, f"the shared network {vpc} has no default security group"
    return vpc, subs[:2], sg[0]["GroupId"]


def _ensure_service_linked_role(ctx):
    """Create-or-adopt the OpenSearch service-linked role a VPC domain needs; never deleted (an
    account-level prerequisite other domains may use)."""
    try:
        ctx.client("iam").create_service_linked_role(AWSServiceName="opensearchservice.amazonaws.com")
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidInput" and "taken" in err.get("Message", "")):
            raise


def _refusal(fn):
    """(code, message) of the error fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _code(fn) -> str:
    """The error code fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _drop_domain(osc, name):
    """Delete if it exists. The delete is asynchronous and nothing here depends on its completion
    (the default VPC is never deleted), so the teardown does not wait for the domain to vanish."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
