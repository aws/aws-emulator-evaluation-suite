"""list-network-connector-versions-of-deleted-connector-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-network-connector-versions-of-deleted-connector-rejected"
GROUP = "lifecycle"
SERVICES = ["lambda-core"]

_SETTLE_WAIT_S = 720.0
_GONE_WAIT_S = 600.0
_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
# Refusals a freshly created operator role draws until IAM has propagated it.
_ROLE_NOT_READY = (
    "invalid ConnectorOperatorRole permissions",
    "unable to assume the provided NetworkConnectorOperatorRole",
)


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "plane:control",
)
def run(ctx) -> None:
    """Listing a connector's versions succeeds while it exists and, once its deletion completes,
    is refused with ResourceNotFoundException, by its Id (named as its ARN) and by its Name.
    """
    lc = ctx.client("lambda-core")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    name = ctx.unique_name("sim2real-lncvd-")
    holds: list[str] = []
    subnet, group = _network(ctx, ec2, name, holds)
    role_arn = _operator_role(ctx, iam, name, holds)

    created = _create(lc, name, _egress(subnet, [group]), role_arn)
    ident, arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda i=ident: _retire(lc, i, holds))
    assert re.match(
        rf"^arn:aws[a-zA-Z-]*:lambda:{re.escape(ctx.region)}:{account}:network-connector:"
        r"[A-Za-z0-9_-]+$",
        created["Arn"],
    ), f"Create returned Arn {_masked(created['Arn'])}, not a network-connector ARN"
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,140}", ident), f"Create returned Id {ident!r}"
    assert arn.endswith(f":network-connector:{ident}"), (
        f"Create returned Arn {_masked(arn)}, which does not end with the Id {ident!r}"
    )

    active = _poll(
        ctx,
        lambda: lc.get_network_connector(Identifier=ident),
        lambda r: r["State"] != "PENDING",
        "the new connector to leave PENDING",
    )
    assert active["State"] == "ACTIVE", (
        f"the new connector settled in {active['State']!r} ({active.get('StateReasonCode')!r})"
    )

    # The positive control: the same request, on the same connector, before the delete.
    for identifier in (ident, name):
        live = _versions(lc, identifier)
        assert [v["Version"] for v in live] == [1], (
            f"a live connector lists versions {[v['Version'] for v in live]!r}, expected [1]"
        )
        assert live[0]["Id"] == ident, "the version listed belongs to another connector"

    deleted = lc.delete_network_connector(Identifier=ident)
    assert deleted["State"] == "DELETING", f"Delete reported State {deleted['State']!r}"
    _poll(
        ctx,
        lambda: _present(lc, ident),
        lambda present: not present,
        "the deleted connector to stop resolving",
        cap_s=_GONE_WAIT_S,
    )

    # A Name is echoed as sent and an Id as the connector's ARN; both are masked to a template.
    named_as = {ident: (arn, "<connector-arn>"), name: (name, "<name>")}
    for identifier in (ident, name):
        _poll(
            ctx,
            lambda i=identifier: _lists(lc, i),
            lambda listed: not listed,
            "version listing of the deleted connector to stop answering",
            cap_s=_GONE_WAIT_S,
        )
        code, message = _error(
            lambda i=identifier: lc.list_network_connector_versions(Identifier=i)
        )
        echoed, mask = named_as[identifier]
        refused = (code, message.replace(echoed, mask))
        expected = ("ResourceNotFoundException", f"Network connector not found: {mask}")
        assert refused == expected, (
            f"listing versions of the deleted connector by "
            f"{'Id' if identifier == ident else 'Name'} answered {_masked(refused)}"
        )


def _error(call):
    """(code, message) of the refusal call() draws; a success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"the call succeeded where a refusal was expected: {_masked(result)}")


def _lists(lc, identifier):
    """True while ListNetworkConnectorVersions still answers for identifier."""
    try:
        lc.list_network_connector_versions(Identifier=identifier)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _masked(value):
    """repr(value) with account ids masked, so a failure message carries no identity."""
    return re.sub(r"\d{12}", "<account>", repr(value))


def _egress(subnet, groups):
    return {
        "VpcEgressConfiguration": {
            "SubnetIds": [subnet],
            "SecurityGroupIds": list(groups),
            "NetworkProtocol": "IPv4",
            "AssociatedComputeResourceTypes": ["MicroVm"],
        }
    }


def _versions(lc, ident):
    """Every page of ListNetworkConnectorVersions for one connector."""
    out, marker = [], None
    for _ in range(20):
        params = {"Identifier": ident}
        if marker:
            params["Marker"] = marker
        page = lc.list_network_connector_versions(**params)
        items = page["NetworkConnectorVersions"]
        out.extend(items)
        marker = page.get("NextMarker")
        if not marker:
            return out
    raise AssertionError(f"version listing still paging after 20 pages ({len(out)} items)")


def _present(lc, ident):
    try:
        lc.get_network_connector(Identifier=ident)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _poll(ctx, read, done, what, cap_s=_SETTLE_WAIT_S):
    """Read until done(value) holds, backing off from 2 s; raises when the time runs out."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline, pause, value = time.monotonic() + budget, 2.0, None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"waited {budget:.0f}s for {what}; last read {_masked(value)}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _create(lc, name, configuration, role_arn):
    """CreateNetworkConnector, retried with backoff only while the new role propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lc.create_network_connector(
                Name=name,
                Configuration=configuration,
                OperatorRole=role_arn,
                Tags={"sim2real": name},
            )
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt == 9 or not any(m in message for m in _ROLE_NOT_READY):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    raise AssertionError("unreachable")


def _retire(lc, ident, holds):
    """Delete the connector once it is out of PENDING and wait until it is gone; a failure
    keeps its network and role in place."""
    try:
        deadline = time.monotonic() + _GONE_WAIT_S
        pause = 2.0
        sent = False
        while True:
            try:
                state = lc.get_network_connector(Identifier=ident)["State"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if state not in ("PENDING", "DELETING") and not sent:
                lc.delete_network_connector(Identifier=ident)
                sent = True
            if time.monotonic() >= deadline:
                raise AssertionError(f"connector still {state} after {_GONE_WAIT_S:.0f}s")
            time.sleep(pause)
            pause = min(pause * 1.5, 20.0)
    except BaseException as exc:
        holds.append(f"network connector {ident}: {exc}")
        raise


def _guarded(undo, holds, *not_found):
    """A teardown that refuses to run while the connector is not proven gone, and retries a
    dependency the service is still releasing a bounded number of times."""

    def run_undo():
        if holds:
            raise AssertionError(f"kept in place because {holds[0]}")
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in ("DependencyViolation", "DeleteConflict") or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _network(ctx, ec2, name, holds):
    """An own VPC with one subnet and one security group."""
    spec = [{"Key": "sim2real", "Value": name}]
    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": spec}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc), holds, "InvalidVpcID.NotFound"))
    assert re.match(r"^vpc-[0-9a-f]+$", vpc), f"CreateVpc returned {vpc!r}"
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zone, "the region reports no available availability zone"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.71.4.0/24",
        AvailabilityZone=zone[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": spec}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _guarded(lambda: ec2.delete_subnet(SubnetId=subnet), holds, "InvalidSubnetID.NotFound")
    )
    assert re.match(r"^subnet-[0-9a-f]+$", subnet), f"CreateSubnet returned {subnet!r}"
    gid = ec2.create_security_group(
        GroupName=name,
        Description="sim2real connector egress group",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": spec}],
    )["GroupId"]
    ctx.on_cleanup(
        _guarded(lambda: ec2.delete_security_group(GroupId=gid), holds, "InvalidGroup.NotFound")
    )
    assert re.match(r"^sg-[0-9a-f]+$", gid), f"CreateSecurityGroup returned {gid!r}"
    return subnet, gid


def _operator_role(ctx, iam, name, holds):
    """A role the connector service assumes to place its interfaces in the own VPC."""
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), holds, "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_ROLE_POLICY)
    ctx.on_cleanup(
        _guarded(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_ROLE_POLICY),
            holds,
            "NoSuchEntity",
        )
    )
    assert re.match(r"^arn:aws[a-zA-Z-]*:iam::\d{12}:role/", arn), (
        f"CreateRole returned {_masked(arn)}"
    )
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
