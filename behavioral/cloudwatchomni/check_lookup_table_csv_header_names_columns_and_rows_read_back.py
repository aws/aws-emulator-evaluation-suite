"""lookup-table-csv-header-names-columns-and-rows-read-back."""
from __future__ import annotations

import csv
import io
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lookup-table-csv-header-names-columns-and-rows-read-back'
GROUP = 'lookup-tables'
SERVICES = ['cloudwatchomni']

_CSV = (
    "host_group,tier,contact\n"
    "edge,gold,\"ops, primary\"\n"
    "batch,silver,platform\n"
    "web,gold,frontend\n"
    "queue,bronze,platform\n"
)
_ID = re.compile(r"^[0-9a-z]{25}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the lookup's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _masked(msg: str, value: str) -> str:
    """The message with the run's own name or id replaced by a fixed placeholder."""
    return msg.replace(value, "<value>")


def _listed_names(omni) -> list[str]:
    names: list[str] = []
    kwargs: dict = {"maxResults": 100}
    for _ in range(50):
        page = omni.list_lookups(**kwargs)
        names.extend(item["name"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return names
        kwargs["nextToken"] = token
    raise AssertionError("ListLookups kept returning a nextToken after 50 pages")


def _poll(ctx, predicate, what: str):
    left = ctx.time_left()
    budget = max(20.0, min(90.0, (left if left is not None else 120.0) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        names = _listed_names(ctx.client("cloudwatchomni"))
        if predicate(names):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A CSV lookup table takes its columns from the header record, counts only the data rows,
    sizes itself by the CSV's bytes, reads back the same rows, and is listed until deleted.
    """
    omni = ctx.client("cloudwatchomni")
    name = ctx.unique_name("sim2real_behav_lookup_").replace("-", "_").lower()

    created = omni.create_lookup(
        name=name, description="tier per host group", body=_CSV, tags={"sim2real": CHECK}
    )
    arn = created["arn"]
    lookup_id = arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda i=lookup_id: omni.delete_lookup(identifier=i),
                             "ResourceNotFoundException"))
    arn_shape = rf"^arn:aws[a-z-]*:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:lookup/{re.escape(name)}/[0-9a-z]{{25}}$"
    assert re.match(arn_shape, arn), f"CreateLookup returned an ARN of unexpected shape: {arn!r}"
    assert _ID.match(lookup_id), f"the ARN's last segment is not a 25-char id: {lookup_id!r}"

    expected_rows = list(csv.reader(io.StringIO(_CSV)))
    meta = omni.get_lookup(identifier=lookup_id)
    assert meta["name"] == name, f"GetLookup name was {meta['name']!r}, expected {name!r}"
    assert meta["arn"] == arn, "GetLookup returned an ARN other than the one CreateLookup returned"
    assert meta["columns"] == expected_rows[0], (
        f"columns were {meta['columns']!r}, expected the header record {expected_rows[0]!r}"
    )
    assert meta["rowCount"] == len(expected_rows) - 1, (
        f"rowCount was {meta['rowCount']!r}, expected {len(expected_rows) - 1} data rows"
    )
    assert meta["sizeBytes"] == len(_CSV.encode()), (
        f"sizeBytes was {meta['sizeBytes']!r}, expected the CSV's {len(_CSV.encode())} bytes"
    )
    assert meta["description"] == "tier per host group", (
        f"description was {meta.get('description')!r}"
    )
    assert "kmsKeyArn" not in meta, f"a lookup made without a key reports {meta.get('kmsKeyArn')!r}"

    rows = omni.get_lookup_data(identifier=lookup_id)["rows"]
    got_rows = list(csv.reader(io.StringIO(rows)))
    assert got_rows == expected_rows, f"GetLookupData rows parse to {got_rows!r}, expected {expected_rows!r}"

    _poll(ctx, lambda names: name in names, f"ListLookups never listed {name!r}")

    omni.delete_lookup(identifier=lookup_id)
    code, msg = _error(lambda: omni.get_lookup(identifier=lookup_id))
    assert code == "ResourceNotFoundException", f"GetLookup after delete answered {code!r}"
    assert _masked(msg, lookup_id) == "Telemetry lookup not found: <value>", (
        f"GetLookup after delete is not the not-found template naming the id: {msg!r}"
    )
    code, msg = _error(lambda: omni.get_lookup_data(identifier=lookup_id))
    assert code == "ResourceNotFoundException", f"GetLookupData after delete answered {code!r}"
    assert _masked(msg, lookup_id) == "Telemetry lookup not found: <value>", (
        f"GetLookupData after delete is not the not-found template naming the id: {msg!r}"
    )

    _poll(ctx, lambda names: name not in names, f"ListLookups still listed {name!r} after delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
