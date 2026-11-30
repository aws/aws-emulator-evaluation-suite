"""parameter-history-rejects-an-unissued-token-while-issued-tokens-page-versions-in-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-history-rejects-an-unissued-token-while-issued-tokens-page-versions-in-order"
GROUP = "pagination"
SERVICES = ["ssm"]

_PAGE = 2
_FIRST_WRITES = 5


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _walk_history(ssm, name: str) -> tuple[list[list[int]], list[dict]]:
    """Every page of the parameter's history at the small page size, following issued tokens."""
    pages: list[list[int]] = []
    entries: list[dict] = []
    token = None
    for _ in range(20):
        kwargs = {"Name": name, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        page = ssm.get_parameter_history(**kwargs)
        batch = page["Parameters"]
        pages.append([p["Version"] for p in batch])
        entries.extend(batch)
        token = page.get("NextToken")
        if not token:
            return pages, entries
    raise AssertionError(f"history of {name!r} still issued a token after 20 pages: {pages!r}")


def _history_until(ssm, name: str, want_last: int, budget_s: float):
    """Walk the history until its newest entry is ``want_last``; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        pages, entries = _walk_history(ssm, name)
        if entries and entries[-1]["Version"] == want_last:
            return pages, entries
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"history of {name!r} never ended at version {want_last}; pages were {pages!r}"
            )
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetParameterHistory pages a parameter's versions oldest first through the tokens it issues,
    lists a version written moments before as its newest entry, and refuses a token it never issued.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameterHistory.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-versions.html
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-histpage-")
    stamp = ctx.unique_name("rev")
    values = {v: f"{stamp}-{v}" for v in range(1, _FIRST_WRITES + 2)}

    first = ssm.put_parameter(
        Name=name,
        Value=values[1],
        Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    assert first["Version"] == 1, f"the first write produced version {first['Version']!r}"
    for v in range(2, _FIRST_WRITES + 1):
        put = ssm.put_parameter(Name=name, Value=values[v], Type="String", Overwrite=True)
        assert put["Version"] == v, f"write {v} produced version {put['Version']!r}"

    pages, entries = _history_until(ssm, name, _FIRST_WRITES, ctx.time_left() / 4)
    assert all(1 <= len(p) <= _PAGE for p in pages), (
        f"every page holds 1 to {_PAGE} entries at MaxResults={_PAGE}; pages were {pages!r}"
    )
    listed = [e["Version"] for e in entries]
    assert listed == list(range(1, _FIRST_WRITES + 1)), (
        f"issued tokens should walk versions oldest first, once each; got {listed!r}"
    )
    got_values = [e["Value"] for e in entries]
    assert got_values == [values[v] for v in listed], (
        f"each version should hold the value it was written with; got {got_values!r}"
    )

    newest = _FIRST_WRITES + 1
    put = ssm.put_parameter(Name=name, Value=values[newest], Type="String", Overwrite=True)
    assert put["Version"] == newest, f"the fresh write produced version {put['Version']!r}"
    pages, entries = _history_until(ssm, name, newest, ctx.time_left() / 4)
    listed = [e["Version"] for e in entries]
    assert listed == list(range(1, newest + 1)), (
        f"the fresh version should be appended after every older one; got {listed!r}"
    )
    assert entries[-1]["Value"] == values[newest], (
        f"the newest entry should carry the fresh value; got {entries[-1]['Value']!r}"
    )

    unissued = "sim2real" + "A" * 56
    code, message = _refusal(
        lambda: ssm.get_parameter_history(Name=name, MaxResults=_PAGE, NextToken=unissued)
    )
    want = ("InvalidNextToken", f"The following token is invalid: {unissued}.")
    assert (code, message) == want, (
        f"a token the service never issued should be refused; got {(code, message)!r}"
    )

    head = ssm.get_parameter_history(Name=name, MaxResults=_PAGE)
    head_versions = [p["Version"] for p in head["Parameters"]]
    assert head_versions == [1, 2], (
        f"after the refusal the first page should still start at version 1; got {head_versions!r}"
    )
    assert head.get("NextToken"), "the first page of a six-version history should issue a token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
