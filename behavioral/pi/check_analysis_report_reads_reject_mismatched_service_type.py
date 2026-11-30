"""analysis-report-reads-reject-mismatched-service-type."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analysis-report-reads-reject-mismatched-service-type"
GROUP = "negative-classes"
SERVICES = ["pi"]

_ENGINE = "mysql"
_DBI_ID = re.compile(r"^db-[A-Z0-9]+$")
_REPORT_ID = re.compile(r"^report-[0-9a-f]{17}$")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _await_instance(rds, instance: str, want: str | None, budget_s: float = 1200.0) -> None:
    """Poll the instance with backoff until its status is ``want`` (None: gone); raise past budget."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = rds.describe_db_instances(DBInstanceIdentifier=instance)["DBInstances"][0][
                "DBInstanceStatus"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
            status = None
        if status == want:
            return
        if status in ("failed", "incompatible-parameters", "storage-full"):
            raise AssertionError(f"instance reached {status!r} while waiting for {want!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _advanced_instance(ctx) -> str:
    """A MySQL instance of this check's own in Database Insights advanced mode; its DbiResourceId."""
    rds = ctx.client("rds")
    instance = ctx.unique_name("pireport-")
    subnets = f"{instance}-net"
    labels = [{"Key": "check", "Value": CHECK}]

    def _remove() -> None:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=instance, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        _await_instance(rds, instance, None, budget_s=840.0)
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=subnets)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    ctx.on_cleanup(_remove)
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="performance analysis report",
        SubnetIds=ctx.network().subnet_ids,
        Tags=labels,
    )
    rds.create_db_instance(
        DBInstanceIdentifier=instance,
        DBInstanceClass="db.t3.medium",
        Engine=_ENGINE,
        MasterUsername="reportadmin",
        MasterUserPassword=secrets.token_hex(16),
        AllocatedStorage=20,
        StorageType="gp3",
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        EnablePerformanceInsights=True,
        DatabaseInsightsMode="advanced",
        PerformanceInsightsRetentionPeriod=465,
        DBSubnetGroupName=subnets,
        Tags=labels,
    )
    _await_instance(rds, instance, "available")
    dbi = rds.describe_db_instances(DBInstanceIdentifier=instance)["DBInstances"][0]["DbiResourceId"]
    assert _DBI_ID.match(dbi), f"expected a DbiResourceId shaped db-<id>, got {dbi!r}"
    return dbi


def _insight_recommendation_ids(insights: list) -> list[str]:
    """Every RecommendationId the report's insights carry, supporting insights included, sorted."""
    found: list[str] = []
    pending = list(insights)
    while pending:
        insight = pending.pop()
        found.extend(r["RecommendationId"] for r in insight.get("Recommendations", []))
        pending.extend(insight.get("SupportingInsights", []))
    return sorted(found)


def _settled_status(pi, src: dict, report_id: str, budget_s: float) -> str:
    """Poll the report until it leaves RUNNING; raise if it never does within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = pi.get_performance_analysis_report(**src, AnalysisReportId=report_id)[
            "AnalysisReport"
        ]["Status"]
        if status != "RUNNING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"report still RUNNING after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reading a finished analysis report or its recommendations under ServiceType DOCDB, for an
    RDS MySQL source, is refused with InvalidArgumentException naming the engine, while the same
    reads under RDS return the report; once deleted the report reads as not authorized.
    """
    dbi = _advanced_instance(ctx)
    pi = ctx.client("pi")
    src = {"ServiceType": "RDS", "Identifier": dbi}
    wrong = {"ServiceType": "DOCDB", "Identifier": dbi}

    now = datetime.now(timezone.utc)
    report_id = pi.create_performance_analysis_report(
        **src, StartTime=now - timedelta(minutes=20), EndTime=now - timedelta(minutes=5)
    )["AnalysisReportId"]
    assert _REPORT_ID.match(report_id), f"expected an AnalysisReportId shaped report-<17 hex>, got {report_id!r}"

    def _delete_report(rid=report_id) -> None:
        try:
            pi.delete_performance_analysis_report(**src, AnalysisReportId=rid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotAuthorizedException":
                raise

    ctx.on_cleanup(_delete_report)

    status = _settled_status(pi, src, report_id, min(600.0, max(60.0, ctx.time_left() - 420)))
    assert status == "SUCCEEDED", f"expected the report to finish SUCCEEDED, got {status!r}"

    report = pi.get_performance_analysis_report(**src, AnalysisReportId=report_id)["AnalysisReport"]
    assert (report["AnalysisReportId"], report["Identifier"], report["ServiceType"]) == (
        report_id, dbi, "RDS"
    ), "expected the RDS read to return the created report for this source, got " + repr(
        (report["AnalysisReportId"] == report_id, report["Identifier"] == dbi, report["ServiceType"])
    )
    recs = pi.list_performance_analysis_report_recommendations(**src, AnalysisReportId=report_id)
    listed = recs["Recommendations"]
    malformed = [r for r in listed if not r.get("RecommendationId") or "RecommendationDescription" not in r]
    assert not malformed, f"expected each recommendation to carry an id and a description, got {malformed!r}"
    expected = _insight_recommendation_ids(report.get("Insights", []))
    assert sorted(r["RecommendationId"] for r in listed) == expected, (
        f"expected the RDS recommendations read to list exactly the report's insight recommendations "
        f"{expected!r}, got {[r['RecommendationId'] for r in listed]!r}"
    )

    mismatch = ("InvalidArgumentException", f"The specified ServiceType is invalid for engine {_ENGINE}.")
    got = _refusal(lambda: pi.get_performance_analysis_report(**wrong, AnalysisReportId=report_id))
    assert got == mismatch, f"expected GetPerformanceAnalysisReport under DOCDB refused, got {got!r}"
    got = _refusal(
        lambda: pi.list_performance_analysis_report_recommendations(**wrong, AnalysisReportId=report_id)
    )
    assert got == mismatch, f"expected the recommendations read under DOCDB refused, got {got!r}"

    # The refused reads changed nothing: the report still reads back under RDS as before.
    again = pi.get_performance_analysis_report(**src, AnalysisReportId=report_id)["AnalysisReport"]
    keys = ("AnalysisReportId", "Identifier", "ServiceType", "Status", "StartTime", "EndTime")
    before = {k: report.get(k) for k in keys}
    after = {k: again.get(k) for k in keys}
    assert after == before, f"expected the report unchanged by the refused reads, {before!r} became {after!r}"

    pi.delete_performance_analysis_report(**src, AnalysisReportId=report_id)
    gone = ("NotAuthorizedException", "The specified resource is not authorized for this account")
    got = _refusal(lambda: pi.get_performance_analysis_report(**src, AnalysisReportId=report_id))
    assert got == gone, f"expected the deleted report to read as not authorized, got {got!r}"
    got = _refusal(
        lambda: pi.list_performance_analysis_report_recommendations(**src, AnalysisReportId=report_id)
    )
    assert got == gone, f"expected the deleted report's recommendations refused, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
