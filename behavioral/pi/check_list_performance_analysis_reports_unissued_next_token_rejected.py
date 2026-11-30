"""list-performance-analysis-reports-unissued-next-token-rejected."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-performance-analysis-reports-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["pi"]

_INSTANCE_WAIT_S = 1200.0
_TAGS = [{"Key": "sim2real", "Value": "pi-unissued-token"}]
# Matches the NextToken pattern ^[a-zA-Z0-9_=-]+$ but was never handed out by the service.
_UNISSUED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXRva2Vu"
_TOKEN = re.compile(r"[a-zA-Z0-9_=-]+")
_REPORT_ID = re.compile(r"report-[0-9a-f]{17}")
_EXPECTED_MESSAGE = "Specify a valid token."


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPerformanceAnalysisReports refuses a well-formed NextToken it never issued with
    InvalidArgumentException, while the NextToken it issued for the same listing returns the next page.

    Reference: https://docs.aws.amazon.com/performance-insights/latest/APIReference/API_ListPerformanceAnalysisReports.html
    """
    pi = ctx.client("pi")
    dbi = _pi_instance(ctx, advanced=True)

    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    created = set()
    for offset in (20, 14):
        start = now - timedelta(minutes=offset)
        report_id = pi.create_performance_analysis_report(
            ServiceType="RDS", Identifier=dbi, StartTime=start, EndTime=start + timedelta(minutes=6),
            Tags=_TAGS,
        )["AnalysisReportId"]
        ctx.on_cleanup(lambda rid=report_id: _delete_report(pi, dbi, rid))
        assert isinstance(report_id, str) and _REPORT_ID.fullmatch(report_id), (
            f"AnalysisReportId of length {len(str(report_id))} does not match report-<17 hex>"
        )
        created.add(report_id)

    # Positive control: the first page's own token leads to the second, last page.
    first = _first_page_of_two(pi, dbi, created)
    issued = first.get("NextToken")
    assert isinstance(issued, str) and _TOKEN.fullmatch(issued), (
        f"a 1-report page of 2 reports carried NextToken {type(issued).__name__} of length "
        f"{len(issued or '')}, not one matching ^[a-zA-Z0-9_=-]+$"
    )

    code, message = _refusal(
        lambda: pi.list_performance_analysis_reports(
            ServiceType="RDS", Identifier=dbi, MaxResults=1, NextToken=_UNISSUED_TOKEN
        )
    )
    assert (code, message) == ("InvalidArgumentException", _EXPECTED_MESSAGE), (
        f"an unissued NextToken gave {code!r} {message!r}; expected InvalidArgumentException "
        f"{_EXPECTED_MESSAGE!r}"
    )

    second = pi.list_performance_analysis_reports(
        ServiceType="RDS", Identifier=dbi, MaxResults=1, NextToken=issued
    )
    pages = [r["AnalysisReportId"] for r in first["AnalysisReports"] + second["AnalysisReports"]]
    assert sorted(pages) == sorted(created), (
        f"the issued token's two pages held {len(pages)} report(s), {len(set(pages))} distinct; "
        f"expected both created reports once each"
    )
    assert "NextToken" not in second, "the second of two 1-report pages still carried a NextToken"


def _first_page_of_two(pi, dbi, report_ids, wait_s=120.0):
    """Poll until an unpaged list holds both reports, then return the first MaxResults=1 page."""
    deadline = time.monotonic() + wait_s
    while True:
        listed = {
            r["AnalysisReportId"]
            for r in pi.list_performance_analysis_reports(
                ServiceType="RDS", Identifier=dbi, MaxResults=25
            )["AnalysisReports"]
        }
        if report_ids <= listed:
            return pi.list_performance_analysis_reports(
                ServiceType="RDS", Identifier=dbi, MaxResults=1
            )
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(report_ids - listed)} created report(s) still unlisted after {wait_s}s"
            )
        time.sleep(2)


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds raises, quoting its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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
