"""listing-tracks-namespace-and-workgroup-lifecycle."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listing-tracks-namespace-and-workgroup-lifecycle"
GROUP = "lifecycle"
SERVICES = ["redshift-serverless"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s, interval_s, what):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{what} not reached within {timeout_s}s (last observed {last!r})")


def _workgroup_gone(rss, name) -> bool:
    """True once GetWorkgroup refuses ``name`` with ResourceNotFoundException."""
    try:
        rss.get_workgroup(workgroupName=name)
        return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


def _list_namespace_entries(rss):
    entries = {}
    token = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = rss.list_namespaces(**kwargs)
        for n in page["namespaces"]:
            entries[n["namespaceName"]] = n
        token = page.get("nextToken")
        if not token:
            return entries


def _list_workgroup_entries(rss):
    entries = {}
    token = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = rss.list_workgroups(**kwargs)
        for w in page["workgroups"]:
            entries[w["workgroupName"]] = w
        token = page.get("nextToken")
        if not token:
            return entries


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListNamespaces and ListWorkgroups carry exactly the created resource with the same id,
    ARN and settled fields GetNamespace/GetWorkgroup return, and lose it once deleted."""
    rss = ctx.client("redshift-serverless")

    ns = ctx.unique_name("sim2real-behav-rsns-")
    wg = ctx.unique_name("sim2real-behav-rswg-")

    created_ns = rss.create_namespace(
        namespaceName=ns, dbName="dev", tags=[{"key": "sim2real", "value": CHECK}]
    )["namespace"]
    ctx.on_cleanup(_teardown(lambda: rss.delete_namespace(namespaceName=ns),
                             "ResourceNotFoundException"))
    assert created_ns["status"] == "AVAILABLE", (
        f"CreateNamespace returned status {created_ns['status']!r}, expected AVAILABLE")

    created_wg = rss.create_workgroup(
        workgroupName=wg, namespaceName=ns, baseCapacity=32, publiclyAccessible=False,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["workgroup"]
    ctx.on_cleanup(_teardown(lambda: rss.delete_workgroup(workgroupName=wg),
                             "ResourceNotFoundException"))

    got_wg = _poll_until(
        lambda: rss.get_workgroup(workgroupName=wg)["workgroup"],
        lambda w: w["status"] == "AVAILABLE",
        timeout_s=900, interval_s=10, what=f"workgroup {wg} AVAILABLE",
    )
    got_ns = rss.get_namespace(namespaceName=ns)["namespace"]

    ns_entries = _poll_until(
        lambda: _list_namespace_entries(rss), lambda e: ns in e,
        timeout_s=60, interval_s=5, what=f"namespace {ns!r} visible in ListNamespaces",
    )
    ns_entry = ns_entries[ns]
    assert ns_entry["namespaceId"] == got_ns["namespaceId"], (
        f"ListNamespaces entry id {ns_entry['namespaceId']!r} != GetNamespace id "
        f"{got_ns['namespaceId']!r}")
    assert ns_entry["namespaceArn"] == got_ns["namespaceArn"], (
        f"ListNamespaces entry ARN {ns_entry['namespaceArn']!r} != GetNamespace ARN "
        f"{got_ns['namespaceArn']!r}")
    assert ns_entry["status"] == "AVAILABLE", (
        f"ListNamespaces entry status was {ns_entry['status']!r}, expected AVAILABLE")
    assert ns_entry["dbName"] == "dev", f"ListNamespaces entry dbName was {ns_entry['dbName']!r}"

    wg_entries = _poll_until(
        lambda: _list_workgroup_entries(rss), lambda e: wg in e,
        timeout_s=60, interval_s=5, what=f"workgroup {wg!r} visible in ListWorkgroups",
    )
    wg_entry = wg_entries[wg]
    assert wg_entry["workgroupId"] == got_wg["workgroupId"], (
        f"ListWorkgroups entry id {wg_entry['workgroupId']!r} != GetWorkgroup id "
        f"{got_wg['workgroupId']!r}")
    assert wg_entry["workgroupArn"] == got_wg["workgroupArn"], (
        f"ListWorkgroups entry ARN {wg_entry['workgroupArn']!r} != GetWorkgroup ARN "
        f"{got_wg['workgroupArn']!r}")
    assert wg_entry["baseCapacity"] == 32, (
        f"ListWorkgroups entry baseCapacity was {wg_entry['baseCapacity']!r}, expected 32")
    assert wg_entry["trackName"] == "current", (
        f"ListWorkgroups entry trackName was {wg_entry['trackName']!r}, expected 'current'")
    assert wg_entry["endpoint"]["port"] == 5439, (
        f"ListWorkgroups entry endpoint port was {wg_entry['endpoint']['port']!r}, expected 5439")
    assert wg_entry["status"] == "AVAILABLE", (
        f"ListWorkgroups entry status was {wg_entry['status']!r}, expected AVAILABLE")

    rss.delete_workgroup(workgroupName=wg)
    _poll_until(
        lambda: _workgroup_gone(rss, wg), lambda done: done,
        timeout_s=900, interval_s=10, what=f"GetWorkgroup refusing deleted workgroup {wg!r}",
    )
    try:
        rss.get_workgroup(workgroupName=wg)
        raise AssertionError(f"GetWorkgroup on the deleted workgroup {wg!r} unexpectedly succeeded")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
    assert code == "ResourceNotFoundException", (
        f"GetWorkgroup on the deleted workgroup returned {code!r}, expected ResourceNotFoundException")
    assert message == f"Serverless workgroup {wg} not found.", (
        f"GetWorkgroup on the deleted workgroup said {message!r}")
    assert wg not in _list_workgroup_entries(rss), (
        f"workgroup {wg!r} still appears in ListWorkgroups after DeleteWorkgroup completed")

    rss.delete_namespace(namespaceName=ns)
    _poll_until(
        lambda: ns not in _list_namespace_entries(rss), lambda done: done,
        timeout_s=900, interval_s=10, what=f"namespace {ns!r} gone from ListNamespaces",
    )
    assert ns not in _list_namespace_entries(rss), (
        f"namespace {ns!r} still appears in ListNamespaces after DeleteNamespace completed")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
