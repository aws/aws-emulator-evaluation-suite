"""describe-schemas-refused-on-untested-source-endpoint."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-schemas-refused-on-untested-source-endpoint"
GROUP = "validation"
SERVICES = ["dms"]

# An endpoint delete returns at once and the endpoint reads "deleting" for minutes afterwards.
_GONE_BUDGET_S = 600
_SERVER = "source-db.example.invalid"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _expect(got: tuple[str, str], code: str, lead: str, arn: str, what: str) -> None:
    """Grade a refusal: its exact code, a message opening with ``lead`` and ending in ``arn``."""
    got_code, message = got
    assert got_code == code, f"{what} answered code {got_code!r}, expected {code!r}"
    assert message.startswith(lead) and message.endswith(arn), (
        f"{what} answered message {message.replace(arn, '<arn>')!r}, expected {lead!r} ... <arn>"
    )


def _endpoint(dms, arn: str) -> dict:
    found = dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])
    rows = [e for e in found["Endpoints"] if e["EndpointArn"] == arn]
    assert len(rows) == 1, f"DescribeEndpoints by ARN returned {len(rows)} matching rows"
    return rows[0]


def _connections(dms, arn: str) -> list:
    pages = dms.get_paginator("describe_connections").paginate(
        Filters=[{"Name": "endpoint-arn", "Values": [arn]}]
    )
    return [c for page in pages for c in page["Connections"]]


def _wait_gone(dms, arn: str, budget_s: float) -> None:
    """Poll DescribeEndpoints until the endpoint reads not found; raise if it never does."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint was still listed {budget_s:.0f}s after its delete")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _delete(dms, arn: str, budget_s: float) -> None:
    try:
        dms.delete_endpoint(EndpointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundFault":
            raise
    _wait_gone(dms, arn, budget_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeSchemas and DescribeRefreshSchemasStatus refuse a live source endpoint whose schemas
    were never refreshed, leave it active with no connection, and answer not-found once it is gone.
    """
    dms = ctx.client("dms")
    ident = ctx.unique_name("sim2real-schemas-src-")

    created = dms.create_endpoint(
        EndpointIdentifier=ident,
        EndpointType="source",
        EngineName="postgres",
        ServerName=_SERVER,
        Port=5432,
        DatabaseName="inventory",
        Username="app_reader",
        Password="placeholder-not-a-secret-1",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Endpoint"]
    arn = created["EndpointArn"]
    ctx.on_cleanup(
        lambda a=arn: _delete(dms, a, min(_GONE_BUDGET_S, max(120.0, ctx.time_left() - 10)))
    )
    shape = rf"^arn:aws:dms:{re.escape(ctx.region)}:[0-9]{{12}}:endpoint:[0-9A-Z]{{26}}$"
    assert re.match(shape, arn), f"CreateEndpoint returned an ARN of an unexpected shape: {arn!r}"

    live = _endpoint(dms, arn)
    seen = (live["EndpointIdentifier"], live["EndpointType"], live["EngineName"],
            live["ServerName"], live["Status"])
    assert seen == (ident, "SOURCE", "postgres", _SERVER, "active"), (
        f"the new endpoint read back as {seen!r}"
    )
    before = _connections(dms, arn)
    assert before == [], f"an endpoint never tested already lists connections: {before!r}"

    never = "Schemas were never refreshed for endpointArn"
    got = _refusal(lambda: dms.describe_schemas(EndpointArn=arn))
    _expect(got, "InvalidResourceStateFault", never, arn, "DescribeSchemas")

    got = _refusal(lambda: dms.describe_schemas(EndpointArn=arn, MaxRecords=20))
    _expect(got, "InvalidResourceStateFault", never, arn, "DescribeSchemas with MaxRecords=20")

    got = _refusal(lambda: dms.describe_refresh_schemas_status(EndpointArn=arn))
    _expect(got, "InvalidResourceStateFault", never, arn, "DescribeRefreshSchemasStatus")

    # The legal neighbour: the same ARN form naming no endpoint is a different refusal.
    missing = "No endpoint found for endpointArn"
    absent = re.sub(r"endpoint:[0-9A-Z]{26}$", "endpoint:" + "Q" * 26, arn)
    got = _refusal(lambda: dms.describe_schemas(EndpointArn=absent))
    _expect(got, "ResourceNotFoundFault", missing, absent, "DescribeSchemas on an absent ARN")

    after = _endpoint(dms, arn)
    assert after["Status"] == "active", f"the refused reads moved the endpoint to {after['Status']!r}"
    later = _connections(dms, arn)
    assert later == [], f"the refused reads left connections behind: {later!r}"

    dms.delete_endpoint(EndpointArn=arn)
    _wait_gone(dms, arn, min(_GONE_BUDGET_S, max(120.0, ctx.time_left() - 60)))
    got = _refusal(lambda: dms.describe_schemas(EndpointArn=arn))
    _expect(got, "ResourceNotFoundFault", missing, arn, "DescribeSchemas on the deleted endpoint")
    got = _refusal(lambda: dms.describe_refresh_schemas_status(EndpointArn=arn))
    _expect(
        got, "ResourceNotFoundFault", missing, arn, "DescribeRefreshSchemasStatus once deleted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
