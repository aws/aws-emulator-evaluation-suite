"""endpoint-types-filter-matches-the-engine-of-a-created-endpoint."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-types-filter-matches-the-engine-of-a-created-endpoint"
GROUP = "representation"
SERVICES = ["dms"]

_NOT_FOUND = "ResourceNotFoundFault"
_DB_USER = "app_writer"
_DB_PASSWORD = "placeholder-not-a-secret-2"
_MIN_PAGE = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the endpoint's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(dms, filters: list[dict] | None, page_size: int) -> list[dict]:
    """Every DescribeEndpointTypes page for ``filters``, following the marker to the last."""
    pages: list[dict] = []
    kwargs: dict = {"MaxRecords": page_size}
    if filters:
        kwargs["Filters"] = filters
    while True:
        page = dms.describe_endpoint_types(**kwargs)
        pages.append(page)
        marker = page.get("Marker")
        if not marker:
            return pages
        kwargs["Marker"] = marker


def _types(dms, filters: list[dict] | None, page_size: int) -> list[dict]:
    """Every SupportedEndpointType for ``filters``, across pages."""
    return [row for page in _pages(dms, filters, page_size) for row in page["SupportedEndpointTypes"]]


def _endpoint_by_arn(dms, arn: str, budget_s: float) -> dict:
    """Read the endpoint-arn filter until it names exactly the one endpoint; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read = dms.describe_endpoints(
                Filters=[{"Name": "endpoint-arn", "Values": [arn]}])["Endpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
            read = []
        if len(read) == 1 and read[0]["EndpointArn"] == arn:
            return read[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"an endpoint-arn filter matched {len(read)} endpoints, expected 1")
        time.sleep(2)


def _key(row: dict) -> tuple:
    return (row["EngineName"], row["EndpointType"], row.get("EngineDisplayName"))


@tags("axis:happy-path", "cap:c2", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEndpointTypes filters narrow the catalogue to matching rows, paging loses none, and the
    row for a created endpoint's engine and type carries the display name that endpoint reports.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeEndpointTypes.html
    """
    dms = ctx.client("dms")

    everything = _types(dms, None, 100)
    pages = _pages(dms, None, _MIN_PAGE)
    first = pages[0]
    assert len(first["SupportedEndpointTypes"]) <= _MIN_PAGE, (
        f"MaxRecords={_MIN_PAGE} returned {len(first['SupportedEndpointTypes'])} rows on one page")
    assert first.get("Marker"), f"the first page at MaxRecords={_MIN_PAGE} returned no Marker"
    assert len(pages) > 1, f"paging at MaxRecords={_MIN_PAGE} ended after {len(pages)} page"
    paged = [r for page in pages for r in page["SupportedEndpointTypes"]]
    assert sorted(map(_key, paged)) == sorted(map(_key, everything)), (
        f"paging at {_MIN_PAGE} returned {len(paged)} rows against {len(everything)} unpaged, "
        "or other rows")

    source_pg = _types(dms, [{"Name": "engine-name", "Values": ["postgres"]},
                             {"Name": "endpoint-type", "Values": ["source"]}], 100)
    assert source_pg and all((r["EngineName"], r["EndpointType"]) == ("postgres", "source")
                             for r in source_pg), (
        f"engine-name=postgres, endpoint-type=source returned rows {sorted(map(_key, source_pg))!r}")
    want_source_pg = {_key(r) for r in everything
                      if (r["EngineName"], r["EndpointType"]) == ("postgres", "source")}
    assert set(map(_key, source_pg)) == want_source_pg, (
        f"the two-filter read returned {len(source_pg)} rows; the full catalogue holds "
        f"{len(want_source_pg)} postgres source rows")
    row = source_pg[0]
    assert isinstance(row.get("EngineDisplayName"), str) and row["EngineDisplayName"], (
        f"the postgres source row carries display name {row.get('EngineDisplayName')!r}")

    targets = _types(dms, [{"Name": "endpoint-type", "Values": ["target"]}], 100)
    assert targets and all(r["EndpointType"] == "target" for r in targets), (
        f"an endpoint-type=target filter returned types {sorted({r['EndpointType'] for r in targets})!r}")
    want_targets = {_key(r) for r in everything if r["EndpointType"] == "target"}
    assert set(map(_key, targets)) == want_targets, (
        f"the target filter returned {len(targets)} rows; the full catalogue holds {len(want_targets)}")

    ident = ctx.unique_name("dms-ep-types-")
    created = dms.create_endpoint(
        EndpointIdentifier=ident,
        EndpointType="source",
        EngineName="postgres",
        ServerName="db.example.com",
        Port=5432,
        DatabaseName="ledger",
        Username=_DB_USER,
        Password=_DB_PASSWORD,
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["Endpoint"]
    arn = created["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: dms.delete_endpoint(EndpointArn=a), _NOT_FOUND))
    assert re.match(rf"^arn:aws[a-z-]*:dms:{ctx.region}:{ctx.account}:endpoint:[A-Z0-9]+$", arn), (
        f"CreateEndpoint returned an ARN shaped {arn[:40]!r}...")

    left = ctx.time_left()
    budget = max(30.0, min(120.0, (left if left is not None else 240.0) / 4))
    endpoint = _endpoint_by_arn(dms, arn, budget)
    assert endpoint["EngineName"] == row["EngineName"], (
        f"the endpoint reports engine {endpoint['EngineName']!r}, the catalogue row {row['EngineName']!r}")
    assert endpoint["EndpointType"].lower() == row["EndpointType"], (
        f"the endpoint reports type {endpoint['EndpointType']!r}, the catalogue row {row['EndpointType']!r}")
    assert endpoint["EngineDisplayName"] == row["EngineDisplayName"], (
        f"the endpoint reports display name {endpoint['EngineDisplayName']!r}, "
        f"the catalogue row {row['EngineDisplayName']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
