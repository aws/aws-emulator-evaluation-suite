"""e2e-share-accept-use-unshare-directory."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "e2e-share-accept-use-unshare-directory"
GROUP = "e2e"
SERVICES = ["ds"]

_PASSWORD = "Sim2Real-Ds-Pw9!"
_DIR_ACTIVE_TIMEOUT_S = 3600.0
_SHARE_TIMEOUT_S = 900.0
_UNSHARE_TIMEOUT_S = 900.0


# sweep:never — ShareDirectory sends a share invitation to a 12-digit account the run does not own (the caller's id with a digit swapped), which may belong to a stranger
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """Owner side of directory sharing: after a HANDSHAKE ShareDirectory, DescribeSharedDirectories
    shows the share's id, owner, target and method; UnshareDirectory then removes the entry."""
    ds = ctx.client("ds")
    sts = ctx.client("sts")
    owner_account_id = sts.get_caller_identity()["Account"]
    # HANDSHAKE accepts any well-formed account id as target; accepting needs the consumer's credentials.
    peer_account_id = _different_account_id(owner_account_id)

    vpc = _create_vpc_with_subnets(ctx)
    domain = ctx.unique_name("sim2real-ds-share-").lower() + ".test"
    directory_id = ds.create_microsoft_ad(
        Name=domain,
        Password=_PASSWORD,
        Edition="Standard",
        VpcSettings={"VpcId": vpc["vpc_id"], "SubnetIds": vpc["subnet_ids"]},
    )["DirectoryId"]
    ctx.on_cleanup(lambda: ds.delete_directory(DirectoryId=directory_id))
    _wait_for_directory_stage(ctx, ds, directory_id, {"Active"}, _DIR_ACTIVE_TIMEOUT_S)

    shared_directory_id = ds.share_directory(
        DirectoryId=directory_id,
        ShareMethod="HANDSHAKE",
        ShareTarget={"Id": peer_account_id, "Type": "ACCOUNT"},
    )["SharedDirectoryId"]
    ctx.on_cleanup(lambda: _unshare_if_present(ds, directory_id, peer_account_id))

    entry = _wait_for_shared_directory(
        ctx,
        ds,
        directory_id,
        peer_account_id,
        target_statuses={"Shared", "PendingAcceptance"},
        timeout_s=_SHARE_TIMEOUT_S,
    )
    assert entry["SharedDirectoryId"] == shared_directory_id, (
        f"ShareDirectory returned SharedDirectoryId {shared_directory_id!r}, but the "
        f"matching DescribeSharedDirectories entry carries {entry['SharedDirectoryId']!r} "
        f"-- these must identify the same share record"
    )
    assert entry["OwnerAccountId"] == owner_account_id, (
        f"expected DescribeSharedDirectories OwnerAccountId {owner_account_id!r}, "
        f"got {entry['OwnerAccountId']!r}"
    )
    assert entry["SharedAccountId"] == peer_account_id, (
        f"expected DescribeSharedDirectories SharedAccountId {peer_account_id!r}, "
        f"got {entry['SharedAccountId']!r}"
    )
    assert entry["ShareMethod"] == "HANDSHAKE", (
        f"expected ShareMethod 'HANDSHAKE', got {entry['ShareMethod']!r}"
    )

    ds.unshare_directory(
        DirectoryId=directory_id, UnshareTarget={"Id": peer_account_id, "Type": "ACCOUNT"}
    )
    _wait_for_shared_directory_gone(ctx, ds, directory_id, peer_account_id, _UNSHARE_TIMEOUT_S)


def _different_account_id(own_account_id: str) -> str:
    first_digit = own_account_id[0]
    swapped = "1" if first_digit != "1" else "2"
    return swapped + own_account_id[1:]


def _tag_spec(resource_type: str, name: str) -> dict:
    return {"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}


def _create_vpc_with_subnets(ctx) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ds-vpc-")
    vpc_id = ec2.create_vpc(CidrBlock="10.99.0.0/16", TagSpecifications=[_tag_spec("vpc", name)])[
        "Vpc"
    ]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    azs = [az["ZoneName"] for az in ec2.describe_availability_zones()["AvailabilityZones"]][:2]
    subnet_ids = []
    for i, az in enumerate(azs):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.99.{i}.0/24",
            AvailabilityZone=az,
            TagSpecifications=[_tag_spec("subnet", f"{name}-{i}")],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=subnet_id: _delete_net(ec2, "delete_subnet", SubnetId=sid))
        subnet_ids.append(subnet_id)
    return {"vpc_id": vpc_id, "subnet_ids": subnet_ids}


def _wait_for_directory_stage(ctx, ds, directory_id, target_stages, timeout_s, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    stage = None
    while time.monotonic() < deadline:
        desc = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"][0]
        stage = desc["Stage"]
        if stage in target_stages:
            return desc
        if stage in ("Failed", "Inoperable"):
            raise AssertionError(f"directory {directory_id} entered terminal stage {stage}")
        time.sleep(interval_s)
    raise AssertionError(
        f"directory {directory_id} did not reach {target_stages} within {timeout_s}s "
        f"(last stage={stage})"
    )


def _wait_for_shared_directory(
    ctx, ds, directory_id, peer_account_id, target_statuses, timeout_s, interval_s=15.0
):
    deadline = time.monotonic() + timeout_s
    entry = None
    while time.monotonic() < deadline:
        shared = ds.describe_shared_directories(OwnerDirectoryId=directory_id)["SharedDirectories"]
        matches = [s for s in shared if s["SharedAccountId"] == peer_account_id]
        if matches:
            entry = matches[0]
            if entry["ShareStatus"] in target_statuses:
                return entry
            if entry["ShareStatus"] == "ShareFailed":
                raise AssertionError(f"share to {peer_account_id} entered ShareFailed: {entry}")
        time.sleep(interval_s)
    raise AssertionError(
        f"share to {peer_account_id} never reached {target_statuses} within {timeout_s}s "
        f"(last={entry})"
    )


def _wait_for_shared_directory_gone(ctx, ds, directory_id, peer_account_id, timeout_s, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        shared = ds.describe_shared_directories(OwnerDirectoryId=directory_id)["SharedDirectories"]
        matches = [s for s in shared if s["SharedAccountId"] == peer_account_id]
        if not matches or matches[0]["ShareStatus"] == "Deleted":
            return
        last = matches[0]
        time.sleep(interval_s)
    raise AssertionError(f"share to {peer_account_id} was not removed within {timeout_s}s (last={last})")


def _unshare_if_present(ds, directory_id, peer_account_id) -> None:
    from botocore.exceptions import ClientError

    try:
        ds.unshare_directory(
            DirectoryId=directory_id, UnshareTarget={"Id": peer_account_id, "Type": "ACCOUNT"}
        )
    except ClientError as err:
        if err.response["Error"]["Code"] not in ("DirectoryNotSharedException", "EntityDoesNotExistException"):
            raise


# Asynchronously deleted resources (load balancers, directories, endpoints, ...) leave ENIs in the
# subnet / security group for a while, so an immediate delete fails with DependencyViolation. Wait
# (bounded) for the ENIs to go, retry DependencyViolation in the same window, then raise naming the
# ENIs still attached. The window is shared by all of one check's network deletes.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(10)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
