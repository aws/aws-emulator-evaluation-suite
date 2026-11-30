"""list-performance-analysis-reports-orders-by-start-time-not-creation."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-performance-analysis-reports-orders-by-start-time-not-creation"
GROUP = "pagination"
SERVICES = ["pi"]

# A DbiResourceId is db- and upper-case letters and digits; an analysis report id is report- and 17 hex digits.
DBI_ID = re.compile(r"db-[A-Z0-9]+")
REPORT_ID = re.compile(r"report-[0-9a-f]{17}")


def _wait_db_gone(rds, db_id):
    """Delete the database without a snapshot and wait until DescribeDBInstances no longer finds it."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return
        raise
    limit, pause = time.monotonic() + 900, 2
    while time.monotonic() < limit:
        try:
            rds.describe_db_instances(DBInstanceIdentifier=db_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 20)
    raise AssertionError(f"database {db_id} still present after 900 s")


def _drop_sg(ec2, sg_id):
    """Delete the group, backing off while the deleted database's interfaces still hold it."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))


def _drop_subnet_group(rds, name):
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _source(ctx):
    """A private MySQL instance with Database Insights in advanced mode; returns its DbiResourceId."""
    rds, ec2 = ctx.client("rds"), ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-pipg-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    sg = ec2.create_security_group(
        GroupName=f"{name}-sg", Description="sim2real pi data source, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _drop_sg(ec2, g))
    rds.create_db_subnet_group(
        DBSubnetGroupName=f"{name}-net", DBSubnetGroupDescription="sim2real pi data source",
        SubnetIds=net.subnet_ids, Tags=tag_list,
    )
    ctx.on_cleanup(lambda n=f"{name}-net": _drop_subnet_group(rds, n))
    rds.create_db_instance(
        DBInstanceIdentifier=name, Engine="mysql", DBInstanceClass="db.t3.medium",
        AllocatedStorage=20, StorageType="gp2", MasterUsername="sampler",
        MasterUserPassword=secrets.token_hex(16), BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DBSubnetGroupName=f"{name}-net", VpcSecurityGroupIds=[sg],
        EnablePerformanceInsights=True, DatabaseInsightsMode="advanced",
        PerformanceInsightsRetentionPeriod=465, Tags=tag_list,
    )
    ctx.on_cleanup(lambda n=name: _wait_db_gone(rds, n))
    limit = time.monotonic() + 1500
    while True:
        db = rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
        if db["DBInstanceStatus"] == "available":
            dbi = db["DbiResourceId"]
            assert isinstance(dbi, str) and DBI_ID.fullmatch(dbi), f"DbiResourceId {dbi!r} is not db-[A-Z0-9]+"
            return dbi
        assert time.monotonic() < limit, f"database still {db['DBInstanceStatus']!r} after 1500 s"
        time.sleep(2)


def _report(ctx, pi, dbi, start, end):
    """Create an analysis report over [start, end]; its cleanup waits out RUNNING, then deletes it.

    Performance Insights answers an id it no longer holds with NotAuthorizedException."""
    rid = pi.create_performance_analysis_report(
        ServiceType="RDS", Identifier=dbi, StartTime=start, EndTime=end
    )["AnalysisReportId"]
    ctx.on_cleanup(lambda r=rid: _drop_report(pi, dbi, r))
    assert isinstance(rid, str) and REPORT_ID.fullmatch(rid), f"AnalysisReportId {rid!r} is not report-[0-9a-f]{{17}}"
    return rid


def _drop_report(pi, dbi, rid):
    limit = time.monotonic() + 600
    while time.monotonic() < limit:
        try:
            got = pi.get_performance_analysis_report(
                ServiceType="RDS", Identifier=dbi, AnalysisReportId=rid
            )["AnalysisReport"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotAuthorizedException":
                return
            raise
        if got["Status"] != "RUNNING":
            break
        time.sleep(2)
    try:
        pi.delete_performance_analysis_report(
            ServiceType="RDS", Identifier=dbi, AnalysisReportId=rid
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotAuthorizedException":
            raise


def _all_pages(pi, dbi):
    """Every summary across pages of one report each, and how many pages carried a NextToken."""
    rows, tokens, kwargs = [], 0, {}
    for _ in range(20):
        page = pi.list_performance_analysis_reports(
            ServiceType="RDS", Identifier=dbi, MaxResults=1, **kwargs
        )
        rows.extend(page["AnalysisReports"])
        token = page.get("NextToken")
        if not token:
            return rows, tokens
        tokens += 1
        kwargs = {"NextToken": token}
    raise AssertionError(f"still issuing NextToken after 20 one-report pages; {len(rows)} rows")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPerformanceAnalysisReports orders reports by their StartTime, not by when they were
    created, across one-report pages that neither repeat nor drop a report.

    Reference: https://docs.aws.amazon.com/performance-insights/latest/APIReference/API_ListPerformanceAnalysisReports.html
    """
    pi = ctx.client("pi")
    dbi = _source(ctx)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    # The report over the later window is created first, so creation order and StartTime order differ.
    late_start, late_end = now - timedelta(minutes=12), now - timedelta(minutes=2)
    early_start, early_end = now - timedelta(minutes=30), now - timedelta(minutes=20)
    late = _report(ctx, pi, dbi, late_start, late_end)
    early = _report(ctx, pi, dbi, early_start, early_end)

    limit = time.monotonic() + 120
    while True:
        rows, tokens = _all_pages(pi, dbi)
        ids = [r["AnalysisReportId"] for r in rows]
        if late in ids and early in ids:
            break
        assert time.monotonic() < limit, f"both reports never listed; saw {len(ids)} ids"
        time.sleep(2)

    assert len(ids) == len(set(ids)), f"a report repeated across pages: {len(ids)} rows, {len(set(ids))} distinct"
    assert len(ids) == 2, f"the instance holds the check's 2 reports, pages listed {len(ids)}"
    assert tokens == 1, f"2 reports at MaxResults=1 should issue exactly 1 NextToken, got {tokens}"
    assert ids == [early, late], (
        f"expected the report starting {early_start.isoformat()} before the one starting "
        f"{late_start.isoformat()}; order by StartTime was {[r['StartTime'].isoformat() for r in rows]!r}"
    )
    by_id = {r["AnalysisReportId"]: r for r in rows}
    for rid, start, end in ((early, early_start, early_end), (late, late_start, late_end)):
        got = by_id[rid]
        assert (got["StartTime"], got["EndTime"]) == (start, end), (
            f"listed window {got['StartTime'].isoformat()}..{got['EndTime'].isoformat()} != "
            f"requested {start.isoformat()}..{end.isoformat()}"
        )
    assert by_id[late]["CreateTime"] < by_id[early]["CreateTime"], (
        "the later-window report was created first, but CreateTime says "
        f"{by_id[late]['CreateTime'].isoformat()} vs {by_id[early]['CreateTime'].isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
