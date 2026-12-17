"""assessment-describe-and-list-agree-with-what-create-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assessment-describe-and-list-agree-with-what-create-set"
GROUP = "assessments"
SERVICES = ["kafka"]

_TARGET = "express.m7g.large"
_SHARED = ("AssessmentArn", "AssessmentType", "ClusterArn", "CreationTime", "Status", "Tags")


def _wait_budget(ctx, want_s: float, reserve_s: float) -> float:
    """A wait cap that leaves ``reserve_s`` of the runner's budget for teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - reserve_s))


def _until(read, ok, budget_s: float, label: str):
    """Read, and re-read with backoff from 2 s, until ``ok(value)``; raise when the budget ends."""
    stop = time.monotonic() + budget_s
    nap = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 30.0)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _retire_cluster(kafka, arn: str) -> None:
    """Delete the cluster after its create settles and wait until it no longer describes."""
    if _absent(lambda: kafka.describe_cluster_v2(ClusterArn=arn)):
        return
    _until(lambda: kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"],
           lambda s: s != "CREATING", 2400.0, "cluster create settled")
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _until(lambda: _absent(lambda: kafka.describe_cluster_v2(ClusterArn=arn)), bool,
           1800.0, "cluster deleted")


def _retire_assessment(kafka, cluster: str, arn: str) -> None:
    """Delete the assessment once its scan is no longer running."""
    def read():
        return kafka.describe_assessment(ClusterArn=cluster, AssessmentArn=arn)

    if _absent(read):
        return
    _until(lambda: read()["Status"], lambda s: s != "IN_PROGRESS", 600.0,
           "assessment scan stopped")
    try:
        kafka.delete_assessment(ClusterArn=cluster, AssessmentArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _rows(kafka, cluster: str) -> list[dict]:
    """Every ListAssessments item for the cluster, two per page."""
    out, token = [], None
    for _ in range(25):
        req = {"ClusterArn": cluster, "MaxResults": 2}
        if token:
            req["NextToken"] = token
        reply = kafka.list_assessments(**req)
        out.extend(reply.get("Assessments", []))
        token = reply.get("NextToken")
        if not token:
            return out
    raise AssertionError("ListAssessments kept returning NextToken after 25 pages")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAssessment returns the type, cluster, target instance type and tags CreateAssessment
    set, and once the scan ends the ListAssessments item agrees with it on every shared member.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-upgrade-assessment.html
    """
    kafka = ctx.client("kafka")
    net = ctx.network()
    zones = sorted(net.availability_zones)[:2]
    assert len(zones) == 2, f"need subnets in two zones for two brokers, network has {zones!r}"

    name = ctx.unique_name("sim2real-msk-asmt-")
    cluster = kafka.create_cluster_v2(
        ClusterName=name,
        Provisioned={
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.t3.small",
                "ClientSubnets": [net.subnets[z] for z in zones],
                "SecurityGroups": [net.security_group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 10}},
            },
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=cluster: _retire_cluster(kafka, a))
    owner = rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}"
    shaped = re.fullmatch(rf"{owner}:cluster/{re.escape(name)}/([^/]+)", cluster)
    assert shaped, f"CreateClusterV2 returned ClusterArn {cluster!r}"

    state = _until(lambda: kafka.describe_cluster_v2(ClusterArn=cluster)["ClusterInfo"]["State"],
                   lambda s: s != "CREATING", _wait_budget(ctx, 2400.0, 1200.0), "cluster leaves CREATING")
    assert state == "ACTIVE", f"cluster settled in {state!r}, expected ACTIVE"

    label = ctx.unique_name("sim2real-asmt-")
    given_tags = {"sim2real": CHECK, "purpose": label}
    made = kafka.create_assessment(
        ClusterArn=cluster,
        AssessmentType="UPDATE_BROKER_TYPE",
        AssessmentParameters={"TargetInstanceType": _TARGET},
        Tags=given_tags,
    )
    arn = made["AssessmentArn"]
    assert re.fullmatch(rf"{owner}:assessment/{re.escape(shaped.group(1))}/[^/]+", arn), (
        f"CreateAssessment returned AssessmentArn {arn!r} for cluster {cluster!r}"
    )
    ctx.on_cleanup(lambda a=arn: _retire_assessment(kafka, cluster, a))

    final = _until(lambda: kafka.describe_assessment(ClusterArn=cluster, AssessmentArn=arn),
                   lambda d: d["Status"] != "IN_PROGRESS", _wait_budget(ctx, 900.0, 1200.0), "assessment scan ends")
    assert final["Status"] == "COMPLETE", f"assessment ended {final['Status']!r}: {final.get('StatusMessage')!r}"
    assert final["AssessmentArn"] == arn, "DescribeAssessment named a different assessment than it was asked for"
    assert final["ClusterArn"] == cluster, "DescribeAssessment named a different cluster than the create set"
    assert final["AssessmentType"] == "UPDATE_BROKER_TYPE", f"described type {final['AssessmentType']!r}"
    assert final["AssessmentParameters"] == {"TargetInstanceType": _TARGET}, (
        f"described parameters {final['AssessmentParameters']!r}, created with TargetInstanceType {_TARGET!r}"
    )
    assert final["Tags"] == given_tags, f"described tags {final['Tags']!r}, created with {given_tags!r}"

    def _listed():
        return [r for r in _rows(kafka, cluster) if r["AssessmentArn"] == arn]

    rows = _until(_listed, lambda m: bool(m) and m[0]["Status"] == final["Status"],
                  _wait_budget(ctx, 300.0, 1200.0), "assessment listed in its final status")
    assert len(rows) == 1, f"the assessment is listed {len(rows)} times"
    row = rows[0]
    mismatched = sorted(k for k in _SHARED if row.get(k) != final.get(k))
    assert not mismatched, f"ListAssessments and DescribeAssessment disagree on members {mismatched!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
