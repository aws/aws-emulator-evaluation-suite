"""list-performance-analysis-reports-pages-one-report-per-page."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-performance-analysis-reports-pages-one-report-per-page"
GROUP = "pagination"
SERVICES = ["pi"]

_INSTANCE_WAIT_S = 1200.0
_LIST_WAIT_S = 120.0
_TAGS = [{"Key": "sim2real", "Value": "pi-report-paging"}]
_REPORT_ID = re.compile(r"report-[0-9a-f]{17}")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxResults=1, ListPerformanceAnalysisReports hands out a NextToken per page until the last,
    visits each of three reports exactly once, and orders them by ascending StartTime, not by creation.

    Reference: https://docs.aws.amazon.com/performance-insights/latest/APIReference/API_ListPerformanceAnalysisReports.html
    """
    pi = ctx.client("pi")
    dbi = _pi_instance(ctx, advanced=True)

    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    # Created middle, earliest, latest: neither creation order nor its reverse is StartTime order.
    offsets_min = (21, 27, 15)
    created = {}
    for offset in offsets_min:
        start = now - timedelta(minutes=offset)
        report_id = pi.create_performance_analysis_report(
            ServiceType="RDS", Identifier=dbi, StartTime=start, EndTime=start + timedelta(minutes=6),
            Tags=_TAGS,
        )["AnalysisReportId"]
        ctx.on_cleanup(lambda rid=report_id: _delete_report(pi, dbi, rid))
        assert isinstance(report_id, str) and _REPORT_ID.fullmatch(report_id), (
            f"AnalysisReportId of length {len(str(report_id))} does not match report-<17 hex>"
        )
        created[report_id] = start

    _wait_listed(pi, dbi, set(created))

    pages = []
    token = None
    for _ in range(10):
        kwargs = {"ServiceType": "RDS", "Identifier": dbi, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = pi.list_performance_analysis_reports(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"paging with MaxResults=1 did not end after {len(pages)} pages")

    sizes = [len(p["AnalysisReports"]) for p in pages]
    assert all(size <= 1 for size in sizes), f"MaxResults=1 pages held {sizes} reports"
    seen = [r["AnalysisReportId"] for p in pages for r in p["AnalysisReports"]]
    assert sorted(seen) == sorted(created), (
        f"pages visited {len(seen)} report(s), {len(set(seen))} distinct; expected each of "
        f"{len(created)} created reports exactly once"
    )
    assert "NextToken" not in pages[-1], "the last page still carried a NextToken"
    assert all(p.get("NextToken") for p in pages[:-1]), (
        f"a page before the last had no NextToken; pages held {sizes} reports"
    )

    starts = [created[rid] for rid in seen]
    listed_starts = [r["StartTime"] for p in pages for r in p["AnalysisReports"]]
    assert listed_starts == starts, (
        f"listed StartTimes {[s.isoformat() for s in listed_starts]} differ from the requested "
        f"{[s.isoformat() for s in starts]}"
    )
    assert starts == sorted(starts), (
        f"reports were listed in StartTime order {[s.isoformat() for s in starts]}, which is not "
        f"ascending by StartTime"
    )


def _wait_listed(pi, dbi, report_ids, wait_s=_LIST_WAIT_S):
    """Poll an unpaged list until every report the check created appears in it."""
    deadline = time.monotonic() + wait_s
    while True:
        listed = {
            r["AnalysisReportId"]
            for r in pi.list_performance_analysis_reports(
                ServiceType="RDS", Identifier=dbi, MaxResults=25
            )["AnalysisReports"]
        }
        if report_ids <= listed:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(report_ids - listed)} created report(s) still unlisted after {wait_s}s"
            )
        time.sleep(2)


def _delete_report(pi, dbi, report_id):
    """Delete one report; PI answers a report id it no longer holds with NotAuthorizedException."""
    try:
        pi.delete_performance_analysis_report(
            ServiceType="RDS", Identifier=dbi, AnalysisReportId=report_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotAuthorizedException":
            raise


def _pi_instance(ctx, *, advanced):
    """A private PostgreSQL instance with Performance Insights on; returns its DbiResourceId."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-pi-")
    group = ec2.create_security_group(
        GroupName=name,
        Description="sim2real performance insights source, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group))
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real performance insights source",
        SubnetIds=net.subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, name))
    insights = {"EnablePerformanceInsights": True}
    if advanced:
        insights.update(DatabaseInsightsMode="advanced", PerformanceInsightsRetentionPeriod=465)
    rds.create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass="db.t3.medium",
        Engine="postgres",
        MasterUsername="pisource",
        MasterUserPassword=secrets.token_hex(16),
        AllocatedStorage=20,
        StorageType="gp3",
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        DBSubnetGroupName=name,
        VpcSecurityGroupIds=[group],
        Tags=_TAGS,
        **insights,
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, name))

    budget = min(_INSTANCE_WAIT_S, _wait_budget(ctx, 60, _INSTANCE_WAIT_S))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        db = rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
        if db["DBInstanceStatus"] == "available":
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"instance still {db['DBInstanceStatus']!r} after {budget:.0f}s of waiting"
            )
        # Back off from 2 s: provisioning takes minutes, and the cap keeps the call count small.
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    assert db.get("PerformanceInsightsEnabled") is True, (
        f"instance reports PerformanceInsightsEnabled={db.get('PerformanceInsightsEnabled')!r}"
    )
    return db["DbiResourceId"]


def _delete_instance(ctx, rds, name):
    """Delete the instance without a snapshot and wait until DescribeDBInstances no longer finds it."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=name, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    budget = max(60.0, _wait_budget(ctx, 90, 900.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        try:
            rds.describe_db_instances(DBInstanceIdentifier=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still present {budget:.0f}s after its delete")
        # Back off from 2 s: a delete takes minutes, and the cap keeps the call count small.
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _delete_subnet_group(rds, name):
    """Delete the subnet group once the instance in it is gone."""
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _delete_group(ec2, group_id):
    """Delete the security group, waiting out the instance's network interfaces releasing it."""
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
