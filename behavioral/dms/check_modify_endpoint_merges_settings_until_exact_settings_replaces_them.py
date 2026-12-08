"""modify-endpoint-merges-settings-until-exact-settings-replaces-them."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-endpoint-merges-settings-until-exact-settings-replaces-them"
GROUP = "representation"
SERVICES = ["dms"]

_NOT_FOUND = "ResourceNotFoundFault"
_NO_MATCH = "No Endpoints found matching provided filters"
_DB_USER = "app_reader"
_DB_PASSWORD = "placeholder-not-a-secret-1"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _read(dms, arn: str) -> dict:
    found = dms.describe_endpoints(
        Filters=[{"Name": "endpoint-arn", "Values": [arn]}])["Endpoints"]
    assert len(found) == 1, f"an endpoint-arn filter matched {len(found)} endpoints"
    return found[0]


def _poll(dms, arn: str, done, what: str, budget_s: float) -> dict:
    """Read the endpoint until ``done(endpoint)`` holds; raise naming ``what`` when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _read(dms, arn)
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {got.get('PostgreSQLSettings')!r}")
        time.sleep(2)


def _delete_unless_deleting(dms, arn: str) -> None:
    """Delete the endpoint unless it is already gone or already deleting."""
    try:
        found = dms.describe_endpoints(
            Filters=[{"Name": "endpoint-arn", "Values": [arn]}])["Endpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return
        raise
    if found and found[0]["Status"] == "deleting":
        return
    dms.delete_endpoint(EndpointArn=arn)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ModifyEndpoint without ExactSettings merges the named settings into the stored ones; with
    ExactSettings the stored engine settings become exactly those sent, and a deleted endpoint is gone.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_ModifyEndpoint.html
    """
    dms = ctx.client("dms")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, (left if left is not None else 240.0) / 5))
    ident = ctx.unique_name("dms-ep-merge-")

    created = dms.create_endpoint(
        EndpointIdentifier=ident,
        EndpointType="source",
        EngineName="postgres",
        ServerName="db.example.com",
        Port=5432,
        DatabaseName="orders",
        Username=_DB_USER,
        Password=_DB_PASSWORD,
        PostgreSQLSettings={"ExecuteTimeout": 120},
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["Endpoint"]
    arn = created["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_unless_deleting(dms, a), _NOT_FOUND))
    assert re.match(rf"^arn:aws[a-z-]*:dms:{ctx.region}:{ctx.account}:endpoint:[A-Z0-9]+$", arn), (
        f"CreateEndpoint returned an ARN shaped {arn[:40]!r}...")
    assert created["PostgreSQLSettings"].get("ExecuteTimeout") == 120, (
        f"CreateEndpoint stored PostgreSQLSettings {created['PostgreSQLSettings']!r}")

    merged = dms.modify_endpoint(
        EndpointArn=arn, ExactSettings=False, Port=5433,
        PostgreSQLSettings={"MaxFileSize": 65536},
    )["Endpoint"]
    assert merged["EndpointArn"] == arn, "ModifyEndpoint answered for another ARN"

    after = _poll(dms, arn, lambda e: e.get("Port") == 5433
                  and e["PostgreSQLSettings"].get("MaxFileSize") == 65536,
                  "the merged Port and MaxFileSize", budget)
    pg = after["PostgreSQLSettings"]
    assert pg.get("ExecuteTimeout") == 120, f"a merge dropped the unnamed ExecuteTimeout: {pg!r}"
    assert (after["ServerName"], after["DatabaseName"], after["Username"]) == (
        "db.example.com", "orders", _DB_USER), (
        f"a merge changed unnamed members: {after['ServerName']!r} {after['DatabaseName']!r}")
    assert after["EndpointIdentifier"] == ident and after["EngineName"] == "postgres", (
        f"a merge changed identity: {after['EndpointIdentifier'] == ident} {after['EngineName']!r}")

    dms.modify_endpoint(
        EndpointArn=arn, ExactSettings=True,
        PostgreSQLSettings={"MaxFileSize": 32768},
    )
    exact = _poll(dms, arn, lambda e: e["PostgreSQLSettings"].get("MaxFileSize") == 32768,
                  "the exact MaxFileSize", budget)
    pg = exact["PostgreSQLSettings"]
    assert "ExecuteTimeout" not in pg, f"ExactSettings kept the unsent ExecuteTimeout: {pg!r}"

    dms.delete_endpoint(EndpointArn=arn)
    # Deletion runs in the background for minutes; bound the wait by what the check has left.
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (left if left is not None else 300.0) - 30.0)
    pause = 2.0
    while True:
        got = None
        try:
            dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        if got is not None or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert got == (_NOT_FOUND, _NO_MATCH), (
        f"a filter on the deleted endpoint gave {got!r}" if got else
        "the endpoint was still listed when the wait for its deletion ran out")

    dead = _refusal(lambda: dms.modify_endpoint(EndpointArn=arn, Port=5434))
    assert dead == ("InvalidParameterValueException", f"Endpoint with arn {arn} does not exist."), (
        f"modifying the deleted endpoint gave {dead[0]!r} {dead[1].replace(arn, '<arn>')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
