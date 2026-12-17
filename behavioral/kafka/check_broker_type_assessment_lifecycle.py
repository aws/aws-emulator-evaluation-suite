"""broker-type-assessment-lifecycle."""
from __future__ import annotations

import datetime
import re
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "broker-type-assessment-lifecycle"
GROUP = "assessments"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
_BROKER_TYPE = "kafka.m7g.large"
_TARGET_TYPE = "express.m7g.large"
_SEVERITIES = {"ERROR", "WARNING", "INFO"}
_CATEGORIES = {"INFRASTRUCTURE", "BROKER_CONFIGURATION", "TOPIC_CONFIGURATION", "CAPACITY", "HEALTH"}


def _remaining(ctx, floor_s: float, cap_s: float) -> float:
    """Seconds a wait may take: what the runner leaves, less a margin, never under the floor."""
    left = ctx.time_left()
    return max(floor_s, min(cap_s, (left if left is not None else cap_s) - 120))


def _poll(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)``; reads first, backs off from 2 s up to 60 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _gone(read, not_found: str) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return True
        raise
    return False


def _security_group(ctx, ec2, vpc_id: str) -> str:
    name = ctx.unique_name("sim2real-msk-assess-")
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real broker group, no ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}],
    )["GroupId"]

    def _delete():
        # The brokers' network interfaces can outlive the cluster briefly; wait for them to go.
        pause = 2.0
        for attempt in range(8):
            try:
                ec2.delete_security_group(GroupId=sg)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)

    ctx.on_cleanup(_delete)
    return sg


def _cluster(ctx, kafka, subnets, sg: str) -> str:
    arn = kafka.create_cluster(
        ClusterName=ctx.unique_name("sim2real-msk-assess-"),
        KafkaVersion=_KAFKA_VERSION,
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": _BROKER_TYPE,
            "ClientSubnets": subnets,
            "SecurityGroups": [sg],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]

    def _delete():
        state = _poll(lambda: kafka.describe_cluster(ClusterArn=arn)["ClusterInfo"]["State"],
                      lambda s: s not in ("CREATING", "UPDATING"),
                      _remaining(ctx, 300, 2400), "cluster settled before delete")
        if state != "DELETING":
            kafka.delete_cluster(ClusterArn=arn)
        _poll(lambda: _gone(lambda: kafka.describe_cluster(ClusterArn=arn), "NotFoundException"),
              bool, _remaining(ctx, 300, 1800), "cluster deleted")

    ctx.on_cleanup(_delete)
    return arn


def _list_assessments(kafka, cluster_arn: str, **kw) -> list[dict]:
    items, token = [], None
    while True:
        page = kafka.list_assessments(ClusterArn=cluster_arn, MaxResults=10,
                                      **kw, **({"NextToken": token} if token else {}))
        items += page.get("Assessments", [])
        token = page.get("NextToken")
        if not token:
            return items


def _findings(kafka, cluster_arn: str, assessment_arn: str) -> list[dict]:
    items, token = [], None
    while True:
        page = kafka.list_assessment_findings(ClusterArn=cluster_arn, AssessmentArn=assessment_arn,
                                              **({"NextToken": token} if token else {}))
        items += page.get("Findings", [])
        token = page.get("NextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A broker-type assessment of a two-zone Standard cluster runs to COMPLETE with findings whose
    per-severity and per-category counts the summary reports, is listed under its cluster with its
    tags, and once deleted leaves the listing and describes as NotFoundException.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-assessments.html
    """
    kafka = ctx.client("kafka")
    ec2 = ctx.client("ec2")
    net = ctx.network(private=True)
    subnets = net.private_subnet_ids[:2]
    assert len(subnets) == 2, f"expected two private subnets in distinct zones, got {subnets!r}"

    sg = _security_group(ctx, ec2, net.vpc_id)
    cluster_arn = _cluster(ctx, kafka, subnets, sg)
    info = _poll(lambda: kafka.describe_cluster(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda i: i["State"] != "CREATING", _remaining(ctx, 600, 3000), "cluster ACTIVE")
    assert info["State"] == "ACTIVE", f"cluster settled in {info['State']!r}, expected ACTIVE"

    marker = ctx.unique_name("sim2real-")
    created = kafka.create_assessment(
        ClusterArn=cluster_arn,
        AssessmentType="UPDATE_BROKER_TYPE",
        AssessmentParameters={"TargetInstanceType": _TARGET_TYPE},
        Tags={"sim2real": marker},
    )
    assessment_arn = created["AssessmentArn"]
    removed = {"done": False}
    ctx.on_cleanup(lambda a=assessment_arn: removed["done"] or _delete_assessment(ctx, kafka, cluster_arn, a))

    prefix = cluster_arn.split(":cluster/")[0]
    shape = re.compile(rf"^{re.escape(prefix)}:assessment/[^/]+/[^/]+$")
    assert shape.match(assessment_arn), f"assessment ARN {assessment_arn!r} is not {shape.pattern!r}"
    assert created["ClusterArn"] == cluster_arn, f"create echoed cluster {created['ClusterArn']!r}"
    assert created["AssessmentType"] == "UPDATE_BROKER_TYPE", f"type {created['AssessmentType']!r}"
    assert created["Status"] in ("IN_PROGRESS", "COMPLETE"), f"new status {created['Status']!r}"
    assert isinstance(created["CreationTime"], datetime.datetime), (
        f"CreationTime {created['CreationTime']!r} is not a timestamp"
    )

    done = _poll(lambda: kafka.describe_assessment(ClusterArn=cluster_arn, AssessmentArn=assessment_arn),
                 lambda d: d["Status"] != "IN_PROGRESS", _remaining(ctx, 300, 900), "assessment finished")
    assert done["Status"] == "COMPLETE", (
        f"assessment ended {done['Status']!r}: {done.get('StatusMessage')!r}"
    )
    assert done["AssessmentArn"] == assessment_arn and done["ClusterArn"] == cluster_arn, (
        f"describe named {done['AssessmentArn']!r} on {done['ClusterArn']!r}"
    )
    assert done["AssessmentParameters"].get("TargetInstanceType") == _TARGET_TYPE, (
        f"parameters read back as {done['AssessmentParameters']!r}"
    )
    assert done.get("Tags") == {"sim2real": marker}, f"tags read back as {done.get('Tags')!r}"
    assert done["CreationTime"] == created["CreationTime"], (
        f"CreationTime moved from {created['CreationTime']!r} to {done['CreationTime']!r}"
    )
    assert done["CompletionTime"] >= done["CreationTime"], (
        f"completed at {done['CompletionTime']!r}, before creation at {done['CreationTime']!r}"
    )

    summary = done["Summary"]
    findings = _findings(kafka, cluster_arn, assessment_arn)
    assert findings, f"no findings for a two-zone, two-broker cluster; summary {summary!r}"
    for f in findings:
        assert f["Severity"] in _SEVERITIES and f["Category"] in _CATEGORIES, (
            f"finding outside the documented severities and categories: {f!r}"
        )
        assert isinstance(f["FindingId"], str) and f["FindingId"], f"finding without an id: {f!r}"
        assert isinstance(f["Message"], str) and f["Message"].strip(), f"finding without a message: {f!r}"
    ids = [f["FindingId"] for f in findings]
    assert len(set(ids)) == len(ids), f"finding ids repeat: {sorted(Counter(ids).items())!r}"
    assert summary["FindingsCapped"] is False, f"a handful of findings reported as capped: {summary!r}"
    assert summary["TotalFindings"] == len(findings), (
        f"summary counts {summary['TotalFindings']} findings, ListAssessmentFindings returned {len(findings)}"
    )
    by_severity = Counter(f["Severity"] for f in findings)
    assert {k: v for k, v in summary["BySeverity"].items() if v} == dict(by_severity), (
        f"summary BySeverity {summary['BySeverity']!r}, findings counted {dict(by_severity)!r}"
    )
    by_category = Counter(f["Category"] for f in findings)
    assert {k: v for k, v in summary["ByCategory"].items() if v} == dict(by_category), (
        f"summary ByCategory {summary['ByCategory']!r}, findings counted {dict(by_category)!r}"
    )
    assert summary["HasBlockingFindings"] is ("ERROR" in by_severity), (
        f"HasBlockingFindings {summary['HasBlockingFindings']!r} with severities {dict(by_severity)!r}"
    )

    listed = _poll(lambda: [a for a in _list_assessments(kafka, cluster_arn) if a["AssessmentArn"] == assessment_arn],
                   lambda m: bool(m) and m[0]["Status"] == "COMPLETE", 120, "assessment listed COMPLETE")
    assert len(listed) == 1, f"assessment listed {len(listed)} times"
    row = listed[0]
    assert row["ClusterArn"] == cluster_arn and row["AssessmentType"] == "UPDATE_BROKER_TYPE", (
        f"listed row {row!r}"
    )
    assert row.get("Tags") == {"sim2real": marker}, f"listed tags {row.get('Tags')!r}"
    by_type = [a["AssessmentArn"] for a in _list_assessments(kafka, cluster_arn, AssessmentType="UPDATE_BROKER_TYPE")]
    assert assessment_arn in by_type, f"type filter dropped the assessment; it returned {len(by_type)} rows"

    deleted = kafka.delete_assessment(ClusterArn=cluster_arn, AssessmentArn=assessment_arn)
    removed["done"] = True
    assert deleted["AssessmentArn"] == assessment_arn, f"delete echoed {deleted['AssessmentArn']!r}"
    _poll(lambda: [a for a in _list_assessments(kafka, cluster_arn) if a["AssessmentArn"] == assessment_arn],
          lambda m: not m, _remaining(ctx, 120, 600), "assessment absent from ListAssessments")
    _poll(lambda: _gone(lambda: kafka.describe_assessment(ClusterArn=cluster_arn, AssessmentArn=assessment_arn),
                        "NotFoundException"),
          bool, _remaining(ctx, 120, 600), "deleted assessment describes as NotFoundException")


def _delete_assessment(ctx, kafka, cluster_arn: str, assessment_arn: str) -> None:
    """Delete the assessment once its scan has stopped; a missing one is already gone."""
    try:
        _poll(lambda: kafka.describe_assessment(ClusterArn=cluster_arn, AssessmentArn=assessment_arn)["Status"],
              lambda s: s != "IN_PROGRESS", _remaining(ctx, 120, 600), "assessment scan stopped")
        kafka.delete_assessment(ClusterArn=cluster_arn, AssessmentArn=assessment_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
