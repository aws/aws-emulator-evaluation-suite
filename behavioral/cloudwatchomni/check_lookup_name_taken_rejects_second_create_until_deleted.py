"""lookup-name-taken-rejects-second-create-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lookup-name-taken-rejects-second-create-until-deleted'
GROUP = 'lookup-tables'
SERVICES = ['cloudwatchomni']

_FIRST = "zone,weight\nnorth,1\nsouth,2\n"
_SECOND = "zone,weight,label\neast,3,x\nwest,4,y\ncentre,5,z\n"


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


def _ids_named(omni, name: str) -> list[str]:
    ids: list[str] = []
    kwargs: dict = {"maxResults": 100}
    for _ in range(50):
        page = omni.list_lookups(**kwargs)
        ids.extend(i["arn"].rsplit("/", 1)[-1] for i in page["items"] if i["name"] == name)
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token
    raise AssertionError("ListLookups kept returning a nextToken after 50 pages")


def _wait_listed(ctx, omni, name: str, want: list[str]) -> None:
    left = ctx.time_left()
    budget = max(20.0, min(90.0, (left if left is not None else 120.0) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        ids = _ids_named(omni, name)
        if ids == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListLookups held {len(ids)} lookup(s) named {name!r}, expected {len(want)}")
        time.sleep(2)


def _create(ctx, omni, name: str, body: str) -> str:
    arn = omni.create_lookup(name=name, body=body, tags={"sim2real": CHECK})["arn"]
    lookup_id = arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda i=lookup_id: omni.delete_lookup(identifier=i),
                             "ResourceNotFoundException"))
    want = (rf"^arn:aws[a-z-]*:cloudwatch:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":lookup/{re.escape(name)}/[0-9a-z]{{25}}$")
    assert re.match(want, arn), f"CreateLookup answered an ARN of another shape: {arn!r}"
    assert re.fullmatch(r"[0-9a-z]{25}", lookup_id), f"the lookup id is not 25 chars of [0-9a-z]: {lookup_id!r}"
    return lookup_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A lookup name is unique in the account and Region: a second create under a live name is a
    ConflictException that leaves the first table as it was, and once it is deleted the name is free.
    """
    omni = ctx.client("cloudwatchomni")
    name = ctx.unique_name("sim2real_behav_lookupdup_").replace("-", "_").lower()

    first_id = _create(ctx, omni, name, _FIRST)

    def second():
        result = omni.create_lookup(name=name, body=_SECOND, tags={"sim2real": CHECK})
        stray = result["arn"].rsplit("/", 1)[-1]
        ctx.on_cleanup(_teardown(lambda i=stray: omni.delete_lookup(identifier=i),
                                 "ResourceNotFoundException"))
        return result

    code, msg = _error(second)
    assert code == "ConflictException", f"a second create under a live name answered {code!r}"
    assert _masked(msg, name) == "Telemetry lookup already exists: <value>", (
        f"the conflict message is not the already-exists template naming the lookup: {msg!r}"
    )

    meta = omni.get_lookup(identifier=first_id)
    assert meta["columns"] == ["zone", "weight"], f"the first table's columns became {meta['columns']!r}"
    assert meta["rowCount"] == 2, f"the first table's rowCount became {meta['rowCount']!r}"
    rows = omni.get_lookup_data(identifier=first_id)["rows"]
    assert rows.splitlines() == _FIRST.splitlines(), f"the first table's rows became {rows!r}"
    _wait_listed(ctx, omni, name, [first_id])

    omni.delete_lookup(identifier=first_id)
    code, msg = _error(lambda: omni.get_lookup(identifier=first_id))
    assert code == "ResourceNotFoundException", f"GetLookup after delete answered {code!r}"
    assert _masked(msg, first_id) == "Telemetry lookup not found: <value>", (
        f"GetLookup after delete is not the not-found template naming the id: {msg!r}"
    )

    second_id = _create(ctx, omni, name, _SECOND)
    assert second_id != first_id, "the re-created lookup reused the deleted table's id"
    again = omni.get_lookup(identifier=second_id)
    assert again["name"] == name, f"the re-created lookup is named {again['name']!r}"
    assert again["columns"] == ["zone", "weight", "label"], f"its columns are {again['columns']!r}"
    assert again["rowCount"] == 3, f"its rowCount is {again['rowCount']!r}"
    _wait_listed(ctx, omni, name, [second_id])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
