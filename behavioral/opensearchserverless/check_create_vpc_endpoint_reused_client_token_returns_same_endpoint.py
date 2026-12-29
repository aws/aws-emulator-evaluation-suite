"""create-vpc-endpoint-reused-client-token-returns-same-endpoint."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpc-endpoint-reused-client-token-returns-same-endpoint"
GROUP = "idempotency"
SERVICES = ["opensearchserverless"]

_ENDPOINT_ID = re.compile(r"vpce-[0-9a-z]+")


def _endpoint_name(ctx) -> str:
    """A lowercase name of 3-32 characters that starts with a letter, as VpcEndpointName requires."""
    raw = re.sub(r"[^a-z0-9-]+", "-", ctx.unique_name("sim2real-vpetok").lower())
    return re.sub(r"-{2,}", "-", raw)[:32].rstrip("-")


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 240.0))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _detail(aoss, endpoint_id: str):
    found = aoss.batch_get_vpc_endpoint(ids=[endpoint_id])["vpcEndpointDetails"]
    return found[0] if found else None


def _names_listed(aoss) -> list[str]:
    """Every VPC endpoint name in the account, across all pages."""
    names: list[str] = []
    token = None
    while True:
        page = aoss.list_vpc_endpoints(**({"nextToken": token} if token else {}))
        names.extend(s["name"] for s in page.get("vpcEndpointSummaries", []))
        token = page.get("nextToken")
        if not token:
            return names


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A CreateVpcEndpoint retried with its clientToken returns the same endpoint and creates no
    second one, while another endpoint in that VPC under a fresh token is refused.
    """
    ec2 = ctx.client("ec2")
    aoss = ctx.client("opensearchserverless")
    label = ctx.unique_name("sim2real-vpetok")
    vpc_id, subnet_id, group_id = _network(ctx, ec2, label)

    name = _endpoint_name(ctx)
    request = {"name": name, "vpcId": vpc_id, "subnetIds": [subnet_id],
               "securityGroupIds": [group_id], "clientToken": str(uuid.uuid4())}
    first = aoss.create_vpc_endpoint(**request)["createVpcEndpointDetail"]
    endpoint_id = first["id"]
    ctx.on_cleanup(lambda eid=endpoint_id: _remove_endpoint(aoss, eid))
    assert _ENDPOINT_ID.fullmatch(endpoint_id), (
        f"the endpoint id is {len(endpoint_id)} characters and does not match vpce-[0-9a-z]+"
    )

    again = aoss.create_vpc_endpoint(**request)["createVpcEndpointDetail"]
    assert (again["id"], again["name"]) == (endpoint_id, name), (
        f"the retried create answered {again!r}; the first create made {first!r}"
    )

    listed = _poll(lambda: _names_listed(aoss), lambda names: name in names,
                   budget_s=_left(ctx, 120.0), what="the endpoint in ListVpcEndpoints")
    assert listed.count(name) == 1, (
        f"ListVpcEndpoints holds {listed.count(name)} endpoints named {name!r}, expected 1"
    )

    other = _endpoint_name(ctx)
    fresh = dict(request, name=other, clientToken=str(uuid.uuid4()))
    code, message = _refusal(lambda: aoss.create_vpc_endpoint(**fresh))
    expected = (f"Failed to create a VpcEndpoint {other} for AccountId {ctx.account} :: "
                f"There is already a VpcEndpoint exist under VpcId {vpc_id}")
    assert (code, message) == ("ConflictException", expected), (
        f"a second endpoint in the same VPC under a new clientToken answered {code!r} {message!r}"
    )
    assert other not in _names_listed(aoss), f"the refused endpoint {other!r} is listed"

    settled = _poll(lambda: _detail(aoss, endpoint_id),
                    lambda d: d is not None and d["status"] == "ACTIVE",
                    budget_s=_left(ctx, 900.0), what="an ACTIVE endpoint")
    assert (settled["vpcId"], settled["subnetIds"]) == (vpc_id, [subnet_id]), (
        f"the endpoint reads vpc {settled['vpcId']!r} subnets {settled['subnetIds']!r}"
    )

    late = aoss.create_vpc_endpoint(**request)["createVpcEndpointDetail"]
    assert (late["id"], late["name"]) == (endpoint_id, name), (
        f"retrying the first create once the endpoint was active answered {late!r}"
    )
    still = _names_listed(aoss)
    assert still.count(name) == 1, (
        f"after the late retry ListVpcEndpoints holds {still.count(name)} endpoints named {name!r}"
    )


def _tagged(kind: str, label: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                           {"Key": "Name", "Value": label}]}


def _network(ctx, ec2, label: str) -> tuple[str, str, str]:
    """A VPC with DNS support and hostnames on, one subnet and one security group, all torn down."""
    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/16",
                            TagSpecifications=[_tagged("vpc", label)])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ec2_delete(ec2, vpc_id, "InvalidVpcID.NotFound",
                                       lambda: ec2.delete_vpc(VpcId=vpc_id)))
    # The service-managed endpoint turns private DNS on, which needs both attributes.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.77.8.0/24",
                                  TagSpecifications=[_tagged("subnet", label)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _ec2_delete(ec2, vpc_id, "InvalidSubnetID.NotFound",
                                       lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    group_id = ec2.create_security_group(
        GroupName=label, Description="sim2real endpoint group", VpcId=vpc_id,
        TagSpecifications=[_tagged("security-group", label)],
    )["GroupId"]
    ctx.on_cleanup(lambda: _ec2_delete(ec2, vpc_id, "InvalidGroup.NotFound",
                                       lambda: ec2.delete_security_group(GroupId=group_id)))
    return vpc_id, subnet_id, group_id


def _ec2_delete(ec2, vpc_id: str, not_found: str, delete) -> None:
    """Delete once the VPC holds no network interface; DependencyViolation is retried, bounded."""
    deadline = time.monotonic() + 240.0
    pause = 2.0
    for _ in range(10):
        held = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]
        if not held:
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation":
                    raise
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"network delete still blocked; {len(held)} interface(s) in the VPC")


def _remove_endpoint(aoss, endpoint_id: str) -> None:
    """Delete the endpoint once it has settled, then wait until it no longer reads back."""
    detail = _poll(lambda: _detail(aoss, endpoint_id),
                   lambda d: d is None or d["status"] != "PENDING",
                   budget_s=600.0, what="a deletable endpoint status")
    if detail is not None and detail["status"] != "DELETING":
        try:
            aoss.delete_vpc_endpoint(id=endpoint_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(lambda: _detail(aoss, endpoint_id), lambda d: d is None,
          budget_s=600.0, what="the deleted endpoint to stop reading back")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
