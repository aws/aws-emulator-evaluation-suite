"""list-network-connector-versions-tracks-each-update."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-network-connector-versions-tracks-each-update"
GROUP = "versioning"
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
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "plane:control",
)
def run(ctx) -> None:
    """A connector lists one version per accepted configuration, each with its own qualified ARN,
    and a version-qualified read serves that version's configuration while the latest stays current.
    """
    lc = ctx.client("lambda-core")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    arn_shape = re.compile(
        rf"^arn:aws[a-zA-Z-]*:lambda:{re.escape(ctx.region)}:{account}:network-connector:"
        r"[A-Za-z0-9_-]+$"
    )

    name = ctx.unique_name("sim2real-lncv-")
    holds: list[str] = []
    subnet, first_sg, second_sg = _network(ctx, ec2, name, holds)
    role_arn = _operator_role(ctx, iam, name, holds)

    created = _create(lc, name, _egress(subnet, [first_sg]), role_arn)
    ident = created["Id"]
    ctx.on_cleanup(lambda i=ident: _retire(lc, i, holds))
    arn = created["Arn"]
    assert arn_shape.match(arn), f"Create returned Arn {_masked(arn)}, not a network-connector ARN"
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,140}", ident), f"Create returned Id {ident!r}"
    assert arn.endswith(f":network-connector:{ident}"), (
        f"Create returned Arn {_masked(arn)}, which does not end with the Id {ident!r}"
    )
    assert created["Name"] == name, f"Create echoed Name {created['Name']!r}, sent {name!r}"
    assert created["Version"] == 1, f"a new connector reports Version {created['Version']!r}"
    assert created["VersionArn"] == f"{arn}:1", (
        f"a new connector's VersionArn is {_masked(created['VersionArn'])}, expected Arn plus ':1'"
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

    first = _versions(lc, ident)
    assert [v["Version"] for v in first] == [1], (
        f"a connector with no update lists versions {[v['Version'] for v in first]!r}, expected [1]"
    )
    _assert_summaries(first, ident, arn, name)
    assert first[0]["State"] == "ACTIVE", f"version 1 lists in State {first[0]['State']!r}"

    updated = lc.update_network_connector(
        Identifier=ident, Configuration=_egress(subnet, [first_sg, second_sg])
    )
    assert updated["Version"] == 2, f"the first update reports Version {updated['Version']!r}"
    assert updated["VersionArn"] == f"{arn}:2", (
        f"the first update's VersionArn is {_masked(updated['VersionArn'])}, expected Arn plus ':2'"
    )
    settled = _poll(
        ctx,
        lambda: lc.get_network_connector(Identifier=ident),
        lambda r: r.get("LastUpdateStatus") not in (None, "InProgress"),
        "the update to finish",
    )
    assert settled["LastUpdateStatus"] == "Successful", (
        f"the update settled as {settled['LastUpdateStatus']!r} "
        f"({settled.get('LastUpdateStatusReason')!r})"
    )
    assert settled["LatestVersion"] == 2, f"Get reports LatestVersion {settled['LatestVersion']!r}"
    assert settled["LatestVersionArn"] == f"{arn}:2", (
        f"Get reports LatestVersionArn {_masked(settled['LatestVersionArn'])}, expected Arn plus ':2'"
    )

    both = _poll(
        ctx,
        lambda: _versions(lc, ident),
        lambda vs: len(vs) >= 2,
        "the second version to list",
    )
    assert sorted(v["Version"] for v in both) == [1, 2], (
        f"after one update the connector lists versions {[v['Version'] for v in both]!r}"
    )
    _assert_summaries(both, ident, arn, name)
    by_number = {v["Version"]: v for v in both}
    assert by_number[1]["LastModified"] <= by_number[2]["LastModified"], (
        f"version 1 was modified at {by_number[1]['LastModified']!r}, after version 2 at "
        f"{by_number[2]['LastModified']!r}"
    )

    active_only = _versions(lc, ident, State="ACTIVE")
    assert sorted(v["Version"] for v in active_only) == [1, 2], (
        f"State=ACTIVE lists versions {[v['Version'] for v in active_only]!r}, expected [1, 2]"
    )
    failed_only = _versions(lc, ident, State="FAILED")
    assert failed_only == [], f"State=FAILED lists versions {[v['Version'] for v in failed_only]!r}"

    expected_groups = {1: [first_sg], 2: sorted([first_sg, second_sg])}
    for number, summary in sorted(by_number.items()):
        pinned = lc.get_network_connector(Identifier=summary["VersionArn"])
        egress = pinned["Configuration"]["VpcEgressConfiguration"]
        assert sorted(egress["SecurityGroupIds"]) == expected_groups[number], (
            f"version {number} read by its VersionArn serves {len(egress['SecurityGroupIds'])} "
            f"security group(s), expected {len(expected_groups[number])}"
        )
        assert egress["SubnetIds"] == [subnet], (
            f"version {number} serves {len(egress['SubnetIds'])} subnet(s), expected the one sent"
        )
        assert pinned["Arn"] == arn, f"version {number} read reports Arn {_masked(pinned['Arn'])}"

    latest = lc.get_network_connector(Identifier=ident)["Configuration"]["VpcEgressConfiguration"]
    assert sorted(latest["SecurityGroupIds"]) == expected_groups[2], (
        f"the unqualified read serves {len(latest['SecurityGroupIds'])} security group(s), "
        "expected the two of the latest version"
    )

    deleted = lc.delete_network_connector(Identifier=ident)
    assert deleted["State"] == "DELETING", f"Delete reported State {deleted['State']!r}"
    _poll(
        ctx,
        lambda: _present(lc, ident),
        lambda present: not present,
        "the deleted connector to stop resolving",
    )
    listed = {c["Id"] for c in _all_connectors(lc)}
    assert ident not in listed, "the deleted connector still appears in ListNetworkConnectors"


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


def _assert_summaries(summaries, ident, arn, name):
    """Every summary names its own connector and a VersionArn derived from its number."""
    for v in summaries:
        assert v["Id"] == ident and v["Arn"] == arn and v["Name"] == name, (
            f"version {v['Version']!r} lists under another connector (Name {v['Name']!r})"
        )
        assert v["VersionArn"] == f"{arn}:{v['Version']}", (
            f"version {v['Version']!r} lists VersionArn {_masked(v['VersionArn'])}, "
            "expected Arn:number"
        )
        assert isinstance(v["LastModified"], datetime.datetime), (
            f"version {v['Version']!r} LastModified is {v['LastModified']!r}"
        )


def _versions(lc, ident, **filters):
    """Every page of ListNetworkConnectorVersions, one item per page so Marker is followed."""
    out, marker = [], None
    for _ in range(20):
        params = dict(filters, Identifier=ident, MaxItems=1)
        if marker:
            params["Marker"] = marker
        page = lc.list_network_connector_versions(**params)
        items = page["NetworkConnectorVersions"]
        assert len(items) <= 1, f"MaxItems=1 returned a page of {len(items)} versions"
        out.extend(items)
        marker = page.get("NextMarker")
        if not marker:
            return out
    raise AssertionError(f"version listing still paging after 20 pages ({len(out)} items)")


def _all_connectors(lc):
    out, marker = [], None
    while True:
        page = lc.list_network_connectors(**({"Marker": marker} if marker else {}))
        out.extend(page["NetworkConnectors"])
        marker = page.get("NextMarker")
        if not marker:
            return out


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
    """An own VPC with one subnet and two security groups."""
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
    groups = []
    for suffix in ("a", "b"):
        gid = ec2.create_security_group(
            GroupName=f"{name}-{suffix}",
            Description="sim2real connector egress group",
            VpcId=vpc,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": spec}],
        )["GroupId"]
        ctx.on_cleanup(
            _guarded(
                lambda g=gid: ec2.delete_security_group(GroupId=g),
                holds,
                "InvalidGroup.NotFound",
            )
        )
        assert re.match(r"^sg-[0-9a-f]+$", gid), f"CreateSecurityGroup returned {gid!r}"
        groups.append(gid)
    assert re.match(r"^subnet-[0-9a-f]+$", subnet), f"CreateSubnet returned {subnet!r}"
    return subnet, groups[0], groups[1]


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
