"""network-connector-update-swaps-security-groups."""
from __future__ import annotations

import json
import random
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'network-connector-update-swaps-security-groups'
GROUP = 'network-connectors'
SERVICES = ['amplifygen3', 'ec2', 'iam']

_SETTLE_WAIT_S = 900.0
_ENI_WAIT_S = 600.0
_ARN_RE = re.compile(r"^arn:aws[a-zA-Z-]*:amplifygen3:[a-z0-9-]+:\d{12}:network-connector/(.+)$")
_UNASSUMABLE = ("Invalid input for CreateNetworkConnector: The service is unable to assume the "
                "provided NetworkConnectorOperatorRole. Please verify the trust policy on the role.")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "network-connectors.amplifygen3.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _operator_policy(region: str, account: str, vpc_id: str) -> str:
    """The four EC2 actions a connector's operator role needs, scoped to one VPC."""
    base = f"arn:aws:ec2:{region}:{account}"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:CreateNetworkInterface",
             "Resource": [f"{base}:subnet/*", f"{base}:security-group/*",
                          f"{base}:network-interface/*"]},
            {"Effect": "Allow", "Action": "ec2:DeleteNetworkInterface",
             "Resource": f"{base}:network-interface/*",
             "Condition": {"StringEquals": {"ec2:Vpc": f"{base}:vpc/{vpc_id}"}}},
            {"Effect": "Allow", "Action": ["ec2:DescribeSubnets", "ec2:DescribeSecurityGroups"],
             "Resource": "*"},
        ],
    })


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 120.0))


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_when_role_assumable(amp, wait_gone, **request) -> dict:
    """CreateNetworkConnector once a new operator role has reached IAM.

    A refusal for an unassumable role still leaves a CREATE_FAILED connector under the name, so
    each refused attempt deletes it and waits until it is gone before the next one.
    """
    # fixed-wait: IAM propagation of the new operator role exposes no condition to poll; the
    # bounded retry below is what makes the create correct, this pause only spares a refusal.
    time.sleep(10)
    pause = 2.0
    for attempt in range(1, 7):
        try:
            return amp.create_network_connector(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("ValidationException", _UNASSUMABLE):
                raise
            if attempt == 6:
                raise
        _teardown(lambda: amp.delete_network_connector(
            NetworkConnectorName=request["NetworkConnectorName"]), "ResourceNotFoundException")()
        wait_gone()
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _settle(amp, name: str, budget_s: float, failed: str) -> dict:
    """GetNetworkConnector once the connector is ACTIVE; a failed state or the budget raises."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = amp.get_network_connector(NetworkConnectorName=name)
        if got["Status"] == "ACTIVE":
            return got
        if got["Status"] == failed:
            raise AssertionError(f"connector reached {failed}: {got.get('StatusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"connector still {got['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _wait_gone(amp, name: str, budget_s: float) -> None:
    """Return once GetNetworkConnector answers ResourceNotFoundException for ``name``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            got = amp.get_network_connector(NetworkConnectorName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if got["Status"] == "DELETE_FAILED":
            raise AssertionError(f"connector delete failed: {got.get('StatusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"connector still {got['Status']!r} {budget_s:.0f}s after delete")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _wait_no_enis(ec2, vpc_id: str, budget_s: float) -> None:
    """Return once the VPC holds no network interface; otherwise raise so the network stays."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            states = sorted(e["Status"] for e in enis)
            raise AssertionError(f"{len(enis)} interface(s) still in the VPC: {states!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _connector_names(amp) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = amp.list_network_connectors(**kwargs)
        names |= {c["NetworkConnectorName"] for c in page["NetworkConnectors"]}
        if not page.get("NextToken"):
            return names
        kwargs = {"NextToken": page["NextToken"]}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """UpdateNetworkConnector with only SecurityGroupIds replaces the connector's security groups
    and keeps its subnets and operator role, once the connector is ACTIVE again; an update naming
    no connector is refused with ResourceNotFoundException, and a deleted connector reads not found.
    """
    amp = ctx.client("amplifygen3")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role_name = ctx.unique_name("sim2real-behav-ag3-op-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    def ec2_tags(kind: str, label: str) -> list:
        return [{"ResourceType": kind,
                 "Tags": tag + [{"Key": "Name", "Value": ctx.unique_name(f"sim2real-{label}-")}]}]

    octet = random.randint(16, 250)
    vpc_id = ec2.create_vpc(
        CidrBlock=f"10.{octet}.0.0/16", TagSpecifications=ec2_tags("vpc", "ag3-vpc"),
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 60})

    iam.put_role_policy(RoleName=role_name, PolicyName="connector-eni",
                        PolicyDocument=_operator_policy(ctx.region, ctx.account, vpc_id))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="connector-eni"),
        "NoSuchEntity"))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the Region offers fewer than two available zones: {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2], start=1):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.{octet}.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=ec2_tags("subnet", "ag3-subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)

    groups = []
    for label in ("first", "second"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-ag3-{label}-"), VpcId=vpc_id,
            Description="connector security group", TagSpecifications=ec2_tags(
                "security-group", f"ag3-{label}"),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        groups.append(gid)

    name = ctx.unique_name("sim2real-behav-ag3-nc-")

    def delete_connector() -> None:
        _teardown(lambda: amp.delete_network_connector(NetworkConnectorName=name),
                  "ResourceNotFoundException")()
        _wait_gone(amp, name, _cap(ctx, _SETTLE_WAIT_S))
        _wait_no_enis(ec2, vpc_id, _cap(ctx, _ENI_WAIT_S))

    # Registered before the create: a refused create can still leave a connector under the name.
    ctx.on_cleanup(delete_connector, holds_earlier=True)
    created = _create_when_role_assumable(
        amp, lambda: _wait_gone(amp, name, _cap(ctx, _SETTLE_WAIT_S)),
        NetworkConnectorName=name, SubnetIds=subnets, SecurityGroupIds=[groups[0]],
        NetworkConnectorRoleArn=role_arn, Tags={"sim2real": CHECK},
    )
    assert created["Status"] in ("CREATING", "ACTIVE"), (
        f"CreateNetworkConnector answered status {created['Status']!r}")

    before = _settle(amp, name, _cap(ctx, _SETTLE_WAIT_S), "CREATE_FAILED")
    match = _ARN_RE.match(before["NetworkConnectorArn"])
    assert match and match.group(1) == name, (
        f"NetworkConnectorArn {before['NetworkConnectorArn']!r} does not name the connector")
    assert before["NetworkConnectorName"] == name, f"name read back {before['NetworkConnectorName']!r}"
    assert set(before["SubnetIds"]) == set(subnets), f"subnets read back {before['SubnetIds']!r}"
    assert before["SecurityGroupIds"] == [groups[0]], (
        f"security groups read back {before['SecurityGroupIds']!r}")
    assert before["NetworkConnectorRoleArn"] == role_arn, "the operator role did not read back"

    updated = amp.update_network_connector(NetworkConnectorName=name, SecurityGroupIds=[groups[1]])
    assert updated["Status"] in ("UPDATING", "ACTIVE"), (
        f"UpdateNetworkConnector answered status {updated['Status']!r}")

    after = _settle(amp, name, _cap(ctx, _SETTLE_WAIT_S), "UPDATE_FAILED")
    assert after["SecurityGroupIds"] == [groups[1]], (
        f"after the update the security groups are {after['SecurityGroupIds']!r}")
    assert set(after["SubnetIds"]) == set(subnets), (
        f"an update without SubnetIds changed the subnets to {after['SubnetIds']!r}")
    assert after["NetworkConnectorRoleArn"] == role_arn, "an update without a role changed the role"
    assert after["NetworkConnectorArn"] == before["NetworkConnectorArn"], "the ARN changed on update"
    assert name in _connector_names(amp), "ListNetworkConnectors does not list the connector"

    missing = ctx.unique_name("sim2real-behav-ag3-none-")
    code, message = _error(lambda: amp.update_network_connector(
        NetworkConnectorName=missing, SecurityGroupIds=[groups[0]]))
    assert (code, message) == (
        "ResourceNotFoundException", f"Network connector '{missing}' not found"), (
        f"updating a connector that does not exist gave {(code, message)!r}")

    amp.delete_network_connector(NetworkConnectorName=name)
    _wait_gone(amp, name, _cap(ctx, _SETTLE_WAIT_S))
    assert name not in _connector_names(amp), "a deleted connector is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
