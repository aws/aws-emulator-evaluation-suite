"""list-applications-type-filter-includes-own-standard-application."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-type-filter-includes-own-standard-application"
GROUP = "applications"
SERVICES = ["appintegrations"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summaries(client, ctx, app_type: str) -> dict:
    """Every ListApplications summary for ``app_type``, keyed by Id, following NextToken."""
    found: dict = {}
    token = None
    while True:
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"ran out of time paging ListApplications; {len(found)} read")
        kwargs = {"ApplicationType": app_type, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = client.list_applications(**kwargs)
        for summary in page.get("Applications", []):
            found[summary["Id"]] = summary
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApplications filtered to STANDARD lists a new application with its own summary;
    filtered to MCP_SERVER it leaves that application out and returns no other type.

    Reference: https://docs.aws.amazon.com/appintegrations/latest/APIReference/API_ListApplications.html
    """
    ai = ctx.client("appintegrations")
    name = ctx.unique_name("sim2real-behav-aint-list-")
    namespace = ctx.unique_name("sim2real-lns-")

    created = ai.create_application(
        Name=name,
        Namespace=namespace,
        ApplicationSourceConfig={"ExternalUrlConfig": {"AccessUrl": "https://example.com/list"}},
        Tags={"sim2real": CHECK},
    )
    arn = created["Arn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: ai.delete_application(Arn=a), "ResourceNotFoundException")
    )
    app_id = created["Id"]
    assert re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", app_id), (
        f"CreateApplication Id {app_id!r} is not a lowercase UUID"
    )
    expected_arn = (
        rf"arn:[^:]+:app-integrations:{re.escape(ctx.region)}:{ctx.account}:application/{app_id}"
    )
    assert re.fullmatch(expected_arn, arn), f"CreateApplication Arn {arn!r} is not {expected_arn}"

    # A new application may take a moment to reach the listing; read until it shows, bounded.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    standard = _summaries(ai, ctx, "STANDARD")
    while app_id not in standard:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the new application {name!r} is missing from {len(standard)} STANDARD summaries"
            )
        time.sleep(2)
        standard = _summaries(ai, ctx, "STANDARD")
    summary = standard[app_id]
    assert summary["Arn"] == arn, f"summary Arn {summary.get('Arn')!r} differs from {arn!r}"
    assert summary["Name"] == name, f"summary Name {summary.get('Name')!r}, expected {name!r}"
    assert summary["Namespace"] == namespace, (
        f"summary Namespace {summary.get('Namespace')!r}, expected {namespace!r}"
    )
    assert summary.get("ApplicationType") == "STANDARD", (
        f"summary ApplicationType {summary.get('ApplicationType')!r}, expected 'STANDARD'"
    )

    detail = ai.get_application(Arn=arn)
    assert summary["CreatedTime"] == detail["CreatedTime"], (
        f"summary CreatedTime {summary['CreatedTime']!r} differs from the read's "
        f"{detail['CreatedTime']!r}"
    )

    mcp = _summaries(ai, ctx, "MCP_SERVER")
    assert app_id not in mcp, "the STANDARD application is listed under the MCP_SERVER filter"
    wrong = sorted(
        str(s.get("ApplicationType"))
        for s in mcp.values()
        if s.get("ApplicationType") != "MCP_SERVER"
    )
    assert not wrong, f"the MCP_SERVER filter returned summaries of type {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
