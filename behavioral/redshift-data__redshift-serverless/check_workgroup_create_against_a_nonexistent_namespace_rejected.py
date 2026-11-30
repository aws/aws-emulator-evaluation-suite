"""workgroup-create-against-a-nonexistent-namespace-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "workgroup-create-against-a-nonexistent-namespace-rejected"
GROUP = "rejection"
SERVICES = ["redshift-data", "redshift-serverless"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateWorkgroup naming a namespace that does not exist is rejected, and the same call
    against a namespace this check just created succeeds and runs a statement through it.
    """
    rss = ctx.client("redshift-serverless")
    rd = ctx.client("redshift-data")

    missing_ns = ctx.unique_name("sim2real-rdcombo-missing-ns-")
    bad_wg = ctx.unique_name("sim2real-rdcombo-bad-wg-")
    _NAMESPACE_NOT_FOUND = (
        "ResourceNotFoundException", f"Serverless namespace {missing_ns} not found."
    )
    expect_error(
        lambda: rss.create_workgroup(
            workgroupName=bad_wg, namespaceName=missing_ns, baseCapacity=8,
            publiclyAccessible=False, subnetIds=ctx.network().subnet_ids,
        ),
        *_NAMESPACE_NOT_FOUND,
    )

    ns, wg = _provision(ctx)
    sid = _run_to_terminal(rd, wg, "SELECT 1")
    result = rd.get_statement_result(Id=sid)
    assert result["Records"][0][0].get("longValue") == 1, result["Records"]

    # The workgroup the refused create named was never made, read after the accepted one.
    expect_error(
        lambda: rss.get_workgroup(workgroupName=bad_wg),
        "ResourceNotFoundException", f"Serverless workgroup {bad_wg} not found.",
    )


# ===== self-contained helpers =====


def _error(fn):
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


def _run_to_terminal(rd, workgroup, sql, *, timeout_s=120, interval_s=2.0):
    sid = rd.execute_statement(WorkgroupName=workgroup, Database="dev", Sql=sql)["Id"]
    deadline = time.monotonic() + timeout_s
    desc = None
    while time.monotonic() < deadline:
        desc = rd.describe_statement(Id=sid)
        if desc["Status"] in ("FINISHED", "FAILED", "ABORTED"):
            break
        time.sleep(interval_s)
    else:
        raise AssertionError(f"statement {sid} ({sql!r}) did not reach a terminal status within {timeout_s}s")
    assert desc["Status"] == "FINISHED", f"{sql!r} ended {desc['Status']!r}: {desc.get('Error')!r}"
    assert desc["HasResultSet"] is True, f"{sql!r} finished with no result set: {desc!r}"
    return sid


def _resource_status(describe, extract):
    try:
        return extract(describe())
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await(probe, target, *, timeout_s, interval_s, label):
    deadline = time.monotonic() + timeout_s
    seen = None
    while time.monotonic() < deadline:
        seen = probe()
        if seen == target:
            return seen
        time.sleep(interval_s)
    raise AssertionError(f"{label} never reached {target!r}; last observed {seen!r}")


def _delete_until_gone(delete, probe, *, timeout_s, interval_s, label):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"{label}: delete kept failing ({exc.response['Error']['Code']})")
            time.sleep(interval_s)
    _await(lambda: probe() is None, True, timeout_s=max(1.0, deadline - time.monotonic()),
           interval_s=interval_s, label=f"{label} absent")


def _provision(ctx):
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name("sim2real-rdcombo-ns-")
    wg = ctx.unique_name("sim2real-rdcombo-wg-")

    rss.create_namespace(namespaceName=ns, dbName="dev", tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: rss.delete_namespace(namespaceName=ns),
        lambda: _resource_status(lambda: rss.get_namespace(namespaceName=ns),
                                  lambda r: r["namespace"]["status"]),
        timeout_s=600, interval_s=10, label=f"namespace {ns}",
    ))
    _await(lambda: _resource_status(lambda: rss.get_namespace(namespaceName=ns),
                                     lambda r: r["namespace"]["status"]),
           "AVAILABLE", timeout_s=300, interval_s=5, label=f"namespace {ns}")

    rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, baseCapacity=8, publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids, tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: rss.delete_workgroup(workgroupName=wg),
        lambda: _resource_status(lambda: rss.get_workgroup(workgroupName=wg),
                                  lambda r: r["workgroup"]["status"]),
        timeout_s=600, interval_s=10, label=f"workgroup {wg}",
    ))
    _await(lambda: _resource_status(lambda: rss.get_workgroup(workgroupName=wg),
                                     lambda r: r["workgroup"]["status"]),
           "AVAILABLE", timeout_s=900, interval_s=15, label=f"workgroup {wg}")
    return ns, wg


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
