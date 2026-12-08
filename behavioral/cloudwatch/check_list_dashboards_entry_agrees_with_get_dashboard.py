"""list-dashboards-entry-agrees-with-get-dashboard."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-dashboards-entry-agrees-with-get-dashboard"
GROUP = "dashboards"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _body(title: str, namespace: str, region: str) -> str:
    widget = {
        "type": "metric",
        "x": 0,
        "y": 0,
        "width": 12,
        "height": 6,
        "properties": {
            "title": title,
            "region": region,
            "metrics": [[namespace, "Requests"]],
            "stat": "Sum",
            "period": 300,
        },
    }
    return json.dumps({"widgets": [widget]})


def _listed(cw, prefix: str) -> dict:
    entries = {}
    for page in cw.get_paginator("list_dashboards").paginate(DashboardNamePrefix=prefix):
        for entry in page["DashboardEntries"]:
            entries[entry["DashboardName"]] = entry
    return entries


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListDashboards entry names the same dashboard GetDashboard returns: equal DashboardName
    and DashboardArn, an ARN of the region-less form ending in the name, and the stored body.
    """
    cw = ctx.client("cloudwatch")
    prefix = ctx.unique_name("sim2real-dash-rel-")
    names = [f"{prefix}-alpha", f"{prefix}-beta"]
    namespace = ctx.unique_name("Sim2Real/DashRel")
    bodies = {}
    for idx, name in enumerate(names):
        bodies[name] = _body(f"panel {idx}", namespace, ctx.region)
        cw.put_dashboard(DashboardName=name, DashboardBody=bodies[name])
        ctx.on_cleanup(
            _teardown(lambda n=name: cw.delete_dashboards(DashboardNames=[n]), "ResourceNotFound")
        )

    deadline = time.monotonic() + 60
    entries = _listed(cw, prefix)
    while set(entries) != set(names):
        assert time.monotonic() < deadline, (
            f"ListDashboards under the prefix listed {sorted(entries)!r}, expected {names!r}"
        )
        time.sleep(2)
        entries = _listed(cw, prefix)

    arns = set()
    for name in names:
        entry = entries[name]
        got = cw.get_dashboard(DashboardName=name)
        assert got["DashboardName"] == entry["DashboardName"] == name, (
            f"names disagree: list {entry['DashboardName']!r}, get {got['DashboardName']!r}, "
            f"expected {name!r}"
        )
        assert got["DashboardArn"] == entry["DashboardArn"], (
            f"for {name!r} ListDashboards gave ARN {entry['DashboardArn']!r} but GetDashboard "
            f"gave {got['DashboardArn']!r}"
        )
        pattern = rf"arn:aws[a-z-]*:cloudwatch::{ctx.account}:dashboard/{re.escape(name)}"
        assert re.fullmatch(pattern, got["DashboardArn"]), (
            f"DashboardArn {got['DashboardArn']!r} is not the region-less dashboard ARN of {name!r}"
        )
        assert json.loads(got["DashboardBody"]) == json.loads(bodies[name]), (
            f"GetDashboard body for {name!r} was {got['DashboardBody']!r}"
        )
        arns.add(got["DashboardArn"])
    assert len(arns) == len(names), f"two dashboards share an ARN: {len(arns)} distinct of {len(names)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
