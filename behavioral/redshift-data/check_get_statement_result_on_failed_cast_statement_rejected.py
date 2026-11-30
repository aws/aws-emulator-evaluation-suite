"""get-statement-result-on-failed-cast-statement-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-statement-result-on-failed-cast-statement-rejected"
GROUP = "cast-rejection"
SERVICES = ["redshift-data", "redshift-serverless"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SELECT casting to uuid, a type Redshift does not have, ends FAILED with the engine's
    own error, and GetStatementResult on it is refused with ResourceNotFoundException and an
    unchanged FAILED status, while a SELECT casting to SUPER finishes and its row is readable."""
    rss = ctx.client("redshift-serverless")
    rd = ctx.client("redshift-data")
    wg = _provision_workgroup(ctx, rss)

    bad_id, bad_final = _execute_and_wait(rd, wg, "SELECT 1::uuid")
    assert bad_final["Status"] == "FAILED", f"expected FAILED casting to uuid, got {bad_final!r}"
    assert bad_final["Error"] == 'ERROR: type "uuid" does not exist', (
        f"unexpected engine error for the uuid cast: {bad_final['Error']!r}"
    )
    assert bad_final["HasResultSet"] is False, f"a FAILED cast reports a result set: {bad_final!r}"

    _NO_RESULT = ("ResourceNotFoundException", "Query does not have result. Please check query status with DescribeStatement.")
    code, message = _client_error(lambda: rd.get_statement_result(Id=bad_id))
    assert (code, message) == _NO_RESULT, f"expected {_NO_RESULT!r}, got {(code, message)!r}"

    # effect absent: the failed GetStatementResult call left the statement's own record untouched
    still = rd.describe_statement(Id=bad_id)
    assert still["Status"] == "FAILED", f"statement status changed after the refused read: {still!r}"
    assert still["Error"] == 'ERROR: type "uuid" does not exist', (
        f"statement error text changed after the refused read: {still['Error']!r}"
    )

    # positive control: casting to SUPER, the type Redshift does support, finishes and reads back
    good_id, good_final = _execute_and_wait(rd, wg, "SELECT 42::super")
    assert good_final["Status"] == "FINISHED", f"expected FINISHED casting to super, got {good_final!r}"
    assert good_final["HasResultSet"] is True, f"a FINISHED cast with a row reports no result set: {good_final!r}"
    result = rd.get_statement_result(Id=good_id)
    assert result["Records"] == [[{"stringValue": "42"}]], f"unexpected SUPER row: {result['Records']!r}"


def _client_error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _poll_until(probe, predicate, *, timeout_s, interval_s):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")


def _execute_and_wait(rd, wg, sql, timeout_s=90):
    resp = rd.execute_statement(WorkgroupName=wg["workgroup"], Database=wg["database"], Sql=sql)
    sid = resp["Id"]
    final = _poll_until(
        lambda: rd.describe_statement(Id=sid),
        lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
        timeout_s=timeout_s,
        interval_s=1.5,
    )
    return sid, final


def _namespace_status(rss, ns):
    """The namespace's status, or None once it does not exist; any other error raises."""
    try:
        return rss.get_namespace(namespaceName=ns)["namespace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _workgroup_status(rss, wg):
    """The workgroup's status, or None once it does not exist; any other error raises."""
    try:
        return rss.get_workgroup(workgroupName=wg)["workgroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _provision_workgroup(ctx, rss) -> dict:
    ns = ctx.unique_name("sim2real-rsdns-")
    wg = ctx.unique_name("sim2real-rsdwg-")

    rss.create_namespace(namespaceName=ns, dbName="dev", tags=[{"key": "sim2real", "value": CHECK}])

    def _cleanup_ns():
        try:
            rss.delete_namespace(namespaceName=ns)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_cleanup_ns)
    _poll_until(lambda: _namespace_status(rss, ns), lambda s: s in (None, "AVAILABLE"), timeout_s=180, interval_s=5)

    rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, tags=[{"key": "sim2real", "value": CHECK}],
        subnetIds=ctx.network().subnet_ids,
    )

    def _cleanup_wg():
        try:
            rss.delete_workgroup(workgroupName=wg)
            _poll_until(lambda: _workgroup_status(rss, wg), lambda s: s is None, timeout_s=300, interval_s=10)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_cleanup_wg)
    _poll_until(lambda: _workgroup_status(rss, wg), lambda s: s == "AVAILABLE", timeout_s=900, interval_s=15)
    return {"workgroup": wg, "namespace": ns, "database": "dev"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
