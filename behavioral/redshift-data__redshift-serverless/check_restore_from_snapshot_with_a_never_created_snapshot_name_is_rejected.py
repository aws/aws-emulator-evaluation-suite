"""restore-from-snapshot-with-a-never-created-snapshot-name-is-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "restore-from-snapshot-with-a-never-created-snapshot-name-is-rejected"
GROUP = "snapshot-validation"
SERVICES = ["redshift-data", "redshift-serverless"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RestoreFromSnapshot naming a snapshot that was never created is rejected with
    ResourceNotFoundException naming that snapshot and leaves the namespace with no snapshot;
    the workgroup it named turns AVAILABLE and runs SELECT 1 through redshift-data."""
    rss = ctx.client("redshift-serverless")
    rd = ctx.client("redshift-data")

    ns = ctx.unique_name("sim2real-rsnsx-")
    wg = ctx.unique_name("sim2real-rswgx-")

    rss.create_namespace(namespaceName=ns, dbName="dev",
                          tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _drain_delete(lambda: rss.delete_namespace(namespaceName=ns),
                                         lambda: _namespace_status(rss, ns), f"namespace {ns}"))

    rss.create_workgroup(workgroupName=wg, namespaceName=ns, baseCapacity=8,
                          publiclyAccessible=False,
                          tags=[{"key": "sim2real", "value": CHECK}],
                          subnetIds=ctx.network().subnet_ids)
    ctx.on_cleanup(lambda: _drain_delete(lambda: rss.delete_workgroup(workgroupName=wg),
                                         lambda: _workgroup_status(rss, wg), f"workgroup {wg}"))

    missing_snapshot = ctx.unique_name("sim2real-rssnapx-missing-")
    code, message = _client_error(
        lambda: rss.restore_from_snapshot(namespaceName=ns, workgroupName=wg,
                                           snapshotName=missing_snapshot))
    assert code == "ResourceNotFoundException", (
        f"RestoreFromSnapshot on a snapshot that was never created returned {code!r}, "
        f"expected ResourceNotFoundException: {message!r}")
    expected_message = (
        f"The snapshot {missing_snapshot} was not found. Please Check whether the snapshot "
        f"exists and is owned by or shared with account {ctx.account}.")
    assert message == expected_message, (
        f"expected the message {expected_message!r}, got {message!r}")

    remaining = rss.list_snapshots(namespaceName=ns)["snapshots"]
    assert remaining == [], (
        f"namespace {ns!r} carries snapshot(s) {remaining!r} after a restore that never found one")

    # Positive control: the workgroup the rejected call named is usable, so the snapshot name
    # was the one broken input.
    status = _poll(lambda: _workgroup_status(rss, wg), lambda st: st == "AVAILABLE",
                   timeout_s=600, interval_s=10, label=f"workgroup {wg} reaching AVAILABLE")
    assert status == "AVAILABLE", f"expected workgroup {wg!r} AVAILABLE, got {status!r}"

    statement_id = rd.execute_statement(WorkgroupName=wg, Database="dev", Sql="SELECT 1")["Id"]
    described = _poll(lambda: rd.describe_statement(Id=statement_id),
                      lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                      timeout_s=300, interval_s=2, label=f"statement {statement_id} finishing")
    assert described["Status"] == "FINISHED", (
        f"expected SELECT 1 on workgroup {wg!r} to FINISH, got {described['Status']!r}: "
        f"{described.get('Error')!r}")
    result = rd.get_statement_result(Id=statement_id)
    assert (result["TotalNumRows"], result["Records"]) == (1, [[{"longValue": 1}]]), (
        f"expected SELECT 1 to return one row [[{{'longValue': 1}}]], got "
        f"{(result['TotalNumRows'], result['Records'])!r}")


# ===== self-contained helpers =====


def _client_error(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it SUCCEEDED: {result!r}")


def _poll(probe, done, *, timeout_s, interval_s, label):
    """``probe()`` until ``done(value)``; raise naming the label and the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if done(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{label}: not reached within {timeout_s}s; last {last!r}")


def _not_found_as_none(fn, **kwargs):
    try:
        return fn(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _workgroup_status(rss, wg):
    r = _not_found_as_none(rss.get_workgroup, workgroupName=wg)
    return None if r is None else r["workgroup"]["status"]


def _namespace_status(rss, ns):
    r = _not_found_as_none(rss.get_namespace, namespaceName=ns)
    return None if r is None else r["namespace"]["status"]


def _drain_delete(call, probe, label, *, timeout_s=900, interval_s=15):
    """Issue ``call`` until AWS accepts it, then wait for ``probe`` to report the resource gone."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            call()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)
    while time.monotonic() < deadline:
        if probe() is None:
            return
        time.sleep(interval_s)
    raise AssertionError(f"{label}: still present after {timeout_s}s")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
