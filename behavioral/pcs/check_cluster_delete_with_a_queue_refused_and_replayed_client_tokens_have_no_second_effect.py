"""cluster-delete-with-a-queue-refused-and-replayed-client-tokens-have-no-second-effect."""
from __future__ import annotations

import ipaddress
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-delete-with-a-queue-refused-and-replayed-client-tokens-have-no-second-effect"
GROUP = "idempotency"
SERVICES = ["pcs"]

_ACTIVE_WAIT_S = 1500.0
_GONE_WAIT_S = 900.0
_QUEUE_WAIT_S = 600.0

_PCS_ID = re.compile(r"^pcs_[a-z0-9]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 120.0))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _cluster_or_none(pcs, cluster_id):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_cluster(ctx, pcs, cluster_id) -> None:
    """Delete the cluster unless it is already deleting, then wait until it is gone."""
    current = _cluster_or_none(pcs, cluster_id)
    if current is None:
        return
    if current["status"] != "DELETING":
        _teardown(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id), "ResourceNotFoundException")()
    _poll(lambda: _cluster_or_none(pcs, cluster_id), lambda c: c is None, _budget(ctx, _GONE_WAIT_S), "cluster gone")


def _queue_or_none(pcs, cluster_id, queue_id):
    try:
        return pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id)["queue"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_queue(ctx, pcs, cluster_id, queue_id) -> None:
    """Delete the queue once it is settled, then wait until it is gone."""
    current = _poll(
        lambda: _queue_or_none(pcs, cluster_id, queue_id),
        lambda q: q is None or q["status"] not in ("CREATING", "UPDATING"),
        _budget(ctx, _QUEUE_WAIT_S),
        "queue settled",
    )
    if current is None:
        return
    if current["status"] != "DELETING":
        _teardown(lambda: pcs.delete_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id), "ResourceNotFoundException")()
    _poll(lambda: _queue_or_none(pcs, cluster_id, queue_id), lambda q: q is None, _budget(ctx, _QUEUE_WAIT_S), "queue gone")


def _network(ctx) -> tuple[str, str]:
    """A VPC and one subnet of this check's own, plus that VPC's default security group."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pcsuq")
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_block = ipaddress.IPv4Network((10 << 24, 16))
    vpc_id = ec2.create_vpc(
        CidrBlock=str(vpc_block),
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_retrying(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available zone"
    subnet_block = next(vpc_block.subnets(new_prefix=24))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=str(subnet_block),
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retrying(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    groups = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": ["default"]}]
    )["SecurityGroups"]
    assert len(groups) == 1, f"expected the VPC's one default security group, found {len(groups)}"
    return subnet_id, groups[0]["GroupId"]


def _retrying(undo, not_found: str):
    """Delete with bounded backoff while an ENI the cluster left still drains."""

    def run_undo() -> None:
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 30))

    return run_undo


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteCluster is refused while a queue remains and leaves the cluster ACTIVE; an UpdateQueue
    replayed with its client token returns the original result with no second effect.

    Reference: https://docs.aws.amazon.com/pcs/latest/APIReference/API_UpdateQueue.html
    Reference: https://docs.aws.amazon.com/pcs/latest/APIReference/API_DeleteCluster.html
    """
    pcs = ctx.client("pcs")
    subnet_id, sg_id = _network(ctx)
    name = ctx.unique_name("sim2real-pcsuq").replace("_", "-")[:40]

    created = pcs.create_cluster(
        clusterName=name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [subnet_id], "securityGroupIds": [sg_id]},
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["cluster"]
    cluster_id = created["id"]
    ctx.on_cleanup(lambda: _remove_cluster(ctx, pcs, cluster_id))
    assert _PCS_ID.match(cluster_id), f"cluster id {cluster_id!r} is not of the pcs_ form"

    active = _poll(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        _budget(ctx, _ACTIVE_WAIT_S),
        "cluster ACTIVE",
    )
    assert active["status"] == "ACTIVE", f"cluster reached {active['status']!r}: {active.get('errorInfo')!r}"

    queue_name = ctx.unique_name("sim2real-q").replace("_", "-")[:25]
    queue_id = pcs.create_queue(
        clusterIdentifier=cluster_id, queueName=queue_name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )["queue"]["id"]
    ctx.on_cleanup(lambda: _remove_queue(ctx, pcs, cluster_id, queue_id))
    assert _PCS_ID.match(queue_id), f"queue id {queue_id!r} is not of the pcs_ form"

    def settled():
        return _poll(
            lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id)["queue"],
            lambda q: q["status"] not in ("CREATING", "UPDATING"),
            _budget(ctx, _QUEUE_WAIT_S),
            "queue settled",
        )

    assert settled()["status"] == "ACTIVE", "the new queue did not settle ACTIVE"

    def update(value: str, token: str) -> dict:
        return pcs.update_queue(
            clusterIdentifier=cluster_id,
            queueIdentifier=queue_id,
            slurmConfiguration={"slurmCustomSettings": [{"parameterName": "MaxTime", "parameterValue": value}]},
            clientToken=token,
        )["queue"]

    def max_time(queue: dict) -> list:
        return [
            s["parameterValue"]
            for s in queue.get("slurmConfiguration", {}).get("slurmCustomSettings", [])
            if s["parameterName"] == "MaxTime"
        ]

    token = str(uuid.uuid4())
    first = update("60", token)
    assert max_time(first) == ["60"], f"the update answered MaxTime {max_time(first)!r}, expected ['60']"
    applied = settled()
    assert applied["status"] == "ACTIVE", f"the update settled {applied['status']!r}: {applied.get('errorInfo')!r}"
    assert max_time(applied) == ["60"], f"the queue reads MaxTime {max_time(applied)!r} after the update"
    assert applied["modifiedAt"] == first["modifiedAt"], (
        f"the queue's modifiedAt {applied['modifiedAt']!r} differs from the update's {first['modifiedAt']!r}"
    )

    replay = update("60", token)
    assert replay["modifiedAt"] == first["modifiedAt"], (
        f"the replay answered modifiedAt {replay['modifiedAt']!r}, not the original {first['modifiedAt']!r}"
    )
    assert max_time(replay) == ["60"], f"the replay answered MaxTime {max_time(replay)!r}"
    after_replay = pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id)["queue"]
    assert after_replay["status"] == "ACTIVE", f"the replay started a second update: {after_replay['status']!r}"
    assert after_replay["modifiedAt"] == first["modifiedAt"], (
        f"the replay changed modifiedAt to {after_replay['modifiedAt']!r} from {first['modifiedAt']!r}"
    )

    fresh = update("120", str(uuid.uuid4()))
    assert fresh["modifiedAt"] > first["modifiedAt"], (
        f"a new token answered modifiedAt {fresh['modifiedAt']!r}, not after {first['modifiedAt']!r}"
    )
    changed = settled()
    assert max_time(changed) == ["120"], f"a new token left MaxTime at {max_time(changed)!r}, expected ['120']"

    code, message = _refusal(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=str(uuid.uuid4())))
    assert code == "ConflictException", f"deleting a cluster that holds a queue gave {code!r}: {message!r}"
    expected = "AWS PCS can't delete the cluster you specified because it has associated queues or compute node groups."
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    kept = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    assert kept["status"] == "ACTIVE", f"the refused delete moved the cluster to {kept['status']!r}"

    _remove_queue(ctx, pcs, cluster_id, queue_id)

    first_delete = pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=str(uuid.uuid4()))
    first_delete.pop("ResponseMetadata", None)
    assert first_delete == {}, f"DeleteCluster answered {first_delete!r}, expected an empty result"

    _poll(lambda: _cluster_or_none(pcs, cluster_id), lambda c: c is None, _budget(ctx, _GONE_WAIT_S), "cluster gone")
    code, message = _refusal(lambda: pcs.delete_cluster(clusterIdentifier=cluster_id, clientToken=str(uuid.uuid4())))
    assert code == "ResourceNotFoundException", f"deleting the deleted cluster gave {code!r}: {message!r}"
    assert message == "AWS PCS couldn't find the cluster you specified.", f"unexpected not-found message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
