"""topic-reassignment-refused-on-single-broker-type-cluster."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-reassignment-refused-on-single-broker-type-cluster"
GROUP = "topic-reassignment"
SERVICES = ["kafka"]

_BROKER_TYPE = "kafka.t3.small"
_ABSENT_TYPE = "express.m7g.large"
_NOT_MIXED = (
    "Topic reassignment is only supported on a cluster that is migrating to Express brokers and has"
    " both Standard and Express brokers. To start a migration, use the UpdateBrokerType API, and"
    " retry the operation after the Express brokers are provisioned."
)
_NOT_FOUND = ("NotFoundException", "The requested resource doesn\u2019t exist.")


def _refusal(fn):
    """(Error.Code, Error.Message) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _subnets(ctx):
    """Two private subnets in distinct zones and the security group of the run's network."""
    net = ctx.network()
    zones = list(net.availability_zones)
    assert len(zones) >= 2, f"the network spans {len(zones)} availability zone(s); two are needed"
    return [net.subnets[az] for az in zones[:2]], net.security_group_id


def _remove_cluster(msk, arn):
    """Delete the cluster once it has left CREATING, the one state DeleteCluster refuses."""
    deadline = time.monotonic() + 900
    pause = 2.0
    while True:
        try:
            state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
            if state == "DELETING":
                return
            if state != "CREATING":
                msk.delete_cluster(ClusterArn=arn)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {state} after 900 s; DeleteCluster was not sent")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _wait_active(ctx, msk, arn):
    """Poll DescribeClusterV2 until the cluster settles; raise unless it settles ACTIVE."""
    left = ctx.time_left()
    budget = 1700.0 if left is None else max(60.0, left - 120.0)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        info = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
        if info["State"] != "CREATING":
            assert info["State"] == "ACTIVE", f"cluster settled in {info['State']}, not ACTIVE"
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still CREATING after {budget:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _reassignments(msk, arn):
    return msk.list_topic_reassignments(ClusterArn=arn)["Reassignments"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Topic reassignment calls on an absent cluster answer NotFoundException; an ACTIVE standard-only
    cluster refuses StartTopicReassignment as not mixed-mode and an unknown stop as not found, lists no
    reassignment, and reads DELETING once deleted."""
    msk = ctx.client("kafka")
    absent_cluster = (
        f"arn:aws:kafka:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('absent-')}/{uuid.uuid4()}-2"
    )
    absent_operation = (
        absent_cluster.replace(":cluster/", ":topic-reassignment/", 1) + "/" + str(uuid.uuid4())
    )
    absent = {
        "start-absent-cluster": _refusal(lambda: msk.start_topic_reassignment(
            ClusterArn=absent_cluster, TargetInstanceType=_ABSENT_TYPE, TopicsToInclude=[".*"],
            ClientToken=str(uuid.uuid4()),
        )),
        "stop-absent-cluster": _refusal(lambda: msk.stop_topic_reassignment(
            ClusterArn=absent_cluster, TopicReassignmentOperationArn=absent_operation,
        )),
    }
    masked_absent = {k: (c, m.replace(absent_cluster, "<cluster-arn>").replace(absent_operation, "<operation-arn>"))
                     for k, (c, m) in absent.items()}
    no_cluster = ("NotFoundException", f"The cluster {absent_cluster} doesn't exist.")
    assert absent == {"start-absent-cluster": no_cluster, "stop-absent-cluster": no_cluster}, (
        f"refusals for a cluster that does not exist differ from what is expected: {masked_absent}"
    )

    subnets, sg = _subnets(ctx)
    name = ctx.unique_name("sim2real-behav-reassign-")
    cluster_arn = re.compile(
        "^" + re.escape(f"arn:aws:kafka:{ctx.region}:{ctx.account}:cluster/{name}/")
        + r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-\d+$"
    )
    created = msk.create_cluster_v2(
        ClusterName=name,
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": _BROKER_TYPE,
                "ClientSubnets": subnets,
                "SecurityGroups": [sg],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
            },
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
        },
        Tags={"sim2real": CHECK},
    )
    arn = created["ClusterArn"]
    ctx.on_cleanup(lambda: _remove_cluster(msk, arn))
    assert cluster_arn.match(arn), f"CreateClusterV2 returned a cluster ARN of unexpected shape ({len(arn)} chars)"

    info = _wait_active(ctx, msk, arn)
    assert info["Provisioned"]["BrokerNodeGroupInfo"]["InstanceType"] == _BROKER_TYPE, (
        f"cluster runs {info['Provisioned']['BrokerNodeGroupInfo']['InstanceType']!r}, not {_BROKER_TYPE!r}"
    )

    # Positive control: the reassignment API answers for this cluster, with nothing recorded yet.
    before = _reassignments(msk, arn)
    assert before == [], f"a new cluster lists {len(before)} topic reassignment(s), expected none"

    never_started = arn.replace(":cluster/", ":topic-reassignment/", 1) + "/" + str(uuid.uuid4())

    got = {
        "start-absent-type": _refusal(lambda: msk.start_topic_reassignment(
            ClusterArn=arn, TargetInstanceType=_ABSENT_TYPE, TopicsToInclude=[".*"],
            ClientToken=str(uuid.uuid4()),
        )),
        "start-own-type": _refusal(lambda: msk.start_topic_reassignment(
            ClusterArn=arn, TargetInstanceType=_BROKER_TYPE, TopicsToInclude=[".*"],
            ClientToken=str(uuid.uuid4()),
        )),
        "stop-never-started": _refusal(lambda: msk.stop_topic_reassignment(
            ClusterArn=arn, TopicReassignmentOperationArn=never_started,
        )),
    }
    expected = {
        "start-absent-type": ("BadRequestException", _NOT_MIXED),
        "start-own-type": ("BadRequestException", _NOT_MIXED),
        "stop-never-started": _NOT_FOUND,
    }
    masked = {k: (c, m.replace(arn, "<cluster-arn>").replace(never_started, "<operation-arn>"))
              for k, (c, m) in got.items()}
    assert got == expected, f"refusals differ from what is expected: {masked}"

    after = _reassignments(msk, arn)
    assert after == [], f"refused requests left {len(after)} topic reassignment(s) on the cluster"
    state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    assert state == "ACTIVE", f"the cluster moved to {state} after refused reassignment requests"

    msk.delete_cluster(ClusterArn=arn)
    gone = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    assert gone == "DELETING", f"after DeleteCluster the cluster reads {gone}, not DELETING"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
