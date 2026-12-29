"""update-broker-type-topic-reassignment-auto-outside-mixed-mode-start-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-broker-type-topic-reassignment-auto-outside-mixed-mode-start-rejected"
GROUP = "broker-type"
SERVICES = ["kafka"]

_STANDARD = "kafka.t3.small"
_OTHER_STANDARD = "kafka.m5.large"
_EXPRESS = "express.m7g.large"


def _refusal(fn):
    """(code, message) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"UpdateBrokerType was expected to be refused but returned {result!r}")


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(60.0, min(cap_s, left - 60.0))


def _remove_cluster(msk, arn):
    """Delete the cluster once it leaves CREATING or UPDATING, then wait until it reads NotFound."""
    deadline = time.monotonic() + 3000.0
    pause = 2.0
    sent = False
    while True:
        try:
            state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not sent and state not in ("CREATING", "UPDATING", "DELETING"):
            msk.delete_cluster(ClusterArn=arn)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still reads {state} after 3000 s of teardown")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _wait_active(ctx, msk, arn):
    """Poll DescribeClusterV2 until the cluster leaves CREATING; it must settle ACTIVE."""
    budget = _budget(ctx, 2400.0)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        info = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
        if info["State"] != "CREATING":
            assert info["State"] == "ACTIVE", f"cluster settled {info['State']!r}, not ACTIVE"
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still CREATING after {budget:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _operations(msk, arn):
    """Every cluster operation listed for ``arn``, as (type, operation ARN) pairs."""
    seen, token = set(), None
    while True:
        page = msk.list_cluster_operations_v2(ClusterArn=arn, **({"NextToken": token} if token else {}))
        seen |= {(o.get("OperationType"), o["OperationArn"]) for o in page.get("ClusterOperationInfoList", [])}
        token = page.get("NextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateBrokerType takes TopicReassignment AUTO only on the composite request that starts a
    move to Express brokers: a Standard, Express or unchanged target with AUTO is refused with
    BadRequestException, and the cluster keeps its type, version and operation history."""
    msk = ctx.client("kafka")
    net = ctx.network()
    zones = list(net.availability_zones)
    assert len(zones) >= 2, f"the network spans {len(zones)} availability zone(s); two are needed"

    name = ctx.unique_name("sim2real-behav-brokertype-")
    arn = msk.create_cluster(
        ClusterName=name,
        KafkaVersion="3.9.x",
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": _STANDARD,
            "ClientSubnets": [net.subnets[z] for z in zones[:2]],
            "SecurityGroups": [net.security_group_id],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _remove_cluster(msk, a))
    arn_form = (rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/"
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-\d+")
    assert re.fullmatch(arn_form, arn), f"CreateCluster returned ClusterArn {arn!r}"

    info = _wait_active(ctx, msk, arn)
    version = info["CurrentVersion"]
    assert re.fullmatch(r"K[0-9A-Z]{6,}", version), f"DescribeClusterV2 returned CurrentVersion {version!r}"
    before = _operations(msk, arn)

    def update(target, reassignment=None):
        extra = {"TopicReassignment": reassignment} if reassignment else {}
        return _refusal(lambda: msk.update_broker_type(
            ClusterArn=arn, CurrentVersion=version, TargetInstanceType=target, **extra))

    # Controls: the same targets without AUTO reach the broker-type checks that follow, so the
    # AUTO refusals below come from TopicReassignment alone.
    controls = {"express": update(_EXPRESS, "MANUAL"), "unchanged": update(_STANDARD)}
    expected_controls = {
        "express": ("BadRequestException", (
            f"The {_EXPRESS} broker type isn\u2019t a compatible targetInstanceType for source broker type"
            f" {_STANDARD}. Specify a different targetInstancetype and then try again.")),
        "unchanged": ("BadRequestException", (
            "The specified parameter value is identical to the current value for the cluster."
            " Specify a different value and try again.")),
    }
    assert controls == expected_controls, f"requests without AUTO were refused as {controls!r}"

    auto_refusal = ("BadRequestException", (
        "TopicReassignment can be set to AUTO only when initiating a migration to Express brokers."
        " Remove TopicReassignment from the request. Then, try the operation again."))
    got = {target: update(target, "AUTO") for target in (_OTHER_STANDARD, _EXPRESS, _STANDARD)}
    wrong = {t: r for t, r in got.items() if r != auto_refusal}
    assert not wrong, f"targets with TopicReassignment AUTO were refused otherwise: {wrong!r}"

    after = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    seen = (after["State"], after["Provisioned"]["BrokerNodeGroupInfo"]["InstanceType"],
            after["CurrentVersion"] == version)
    assert seen == ("ACTIVE", _STANDARD, True), (
        f"after the refusals the cluster reads (state, type, same version) {seen!r}"
    )
    added = sorted(str(t) for t, _ in _operations(msk, arn) - before)
    assert not added, f"refused UpdateBrokerType requests left cluster operations: {added!r}"

    msk.delete_cluster(ClusterArn=arn)
    state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    assert state == "DELETING", f"after DeleteCluster the cluster reads {state!r}, not DELETING"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
