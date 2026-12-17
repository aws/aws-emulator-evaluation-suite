"""create-resolver-endpoint-outpost-without-instance-type-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-resolver-endpoint-outpost-without-instance-type-rejected'
GROUP = 'resolver-endpoints'
SERVICES = ['route53resolver']


def _refused(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _named(r53r, name: str) -> list[str]:
    """Ids of every endpoint named ``name``, across pages."""
    found = []
    for page in r53r.get_paginator("list_resolver_endpoints").paginate(
            Filters=[{"Name": "Name", "Values": [name]}]):
        found.extend(e["Id"] for e in page["ResolverEndpoints"] if e.get("Name") == name)
    return found


def _remove_stray(r53r, name: str) -> None:
    """Delete any endpoint a wrongly accepted request made under ``name``."""
    for endpoint_id in _named(r53r, name):
        try:
            r53r.delete_resolver_endpoint(ResolverEndpointId=endpoint_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _delete_group(ec2, group_id: str) -> None:
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30, 2 * 2 ** attempt))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An endpoint request naming an OutpostArn but no PreferredInstanceType is refused for that pair;
    adding the instance type moves the refusal on to the Outpost lookup, and no endpoint is made.
    """
    r53r = ctx.client("route53resolver")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = net.subnet_ids
    assert len(subnets) >= 2, f"the network offers {len(subnets)} subnet(s), two are needed"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-rslvr-opsg-"),
        Description="sim2real resolver endpoint outpost check",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ec2, g))

    name = ctx.unique_name("sim2real-behav-rslvr-op-")
    ctx.on_cleanup(lambda n=name: _remove_stray(r53r, n))
    outpost_arn = f"arn:aws:outposts:{ctx.region}:{ctx.account}:outpost/op-0123456789abcdef0"
    request = {
        "Name": name,
        "SecurityGroupIds": [group_id],
        "Direction": "OUTBOUND",
        "IpAddresses": [{"SubnetId": subnets[0]}, {"SubnetId": subnets[1]}],
        "OutpostArn": outpost_arn,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    code, msg = _refused(lambda: r53r.create_resolver_endpoint(
        CreatorRequestId=str(uuid.uuid4()), **request))
    assert (code, msg) == (
        "InvalidRequestException",
        "[RSLVR-00421] PreferredInstanceType must be provided if Outpost Arn is provided",
    ), f"an OutpostArn with no PreferredInstanceType gave {code!r}: {msg!r}"
    assert _named(r53r, name) == [], "the refused request left an endpoint under its name"

    code, msg = _refused(lambda: r53r.create_resolver_endpoint(
        CreatorRequestId=str(uuid.uuid4()), PreferredInstanceType="m5.large", **request))
    assert (code, msg) == (
        "InvalidRequestException",
        "[RSLVR-00424] In order to create a Resolver endpoint in an Outpost, you must first"
        " create an Outpost Resolver.",
    ), f"the same request with PreferredInstanceType gave {code!r}: {msg!r}"
    assert _named(r53r, name) == [], "the second refused request left an endpoint under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
