"""list-actions-filters-by-source-uri-and-action-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-actions-filters-by-source-uri-and-action-type"
GROUP = "lineage"
SERVICES = ["sagemaker"]

_ACTION_ARN = re.compile(r"^arn:aws[a-z\-]*:sagemaker:[a-z0-9\-]+:(\d{12}):action/(.+)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(10.0, min(120.0, left - 30.0))
    delay = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read was {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 2)


def _list(sm, **filters) -> list:
    out = []
    for page in sm.get_paginator("list_actions").paginate(**filters):
        out.extend(page.get("ActionSummaries", []))
    return out


def _names(summaries) -> list:
    return [s.get("ActionName") for s in summaries]


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListActions returns only the actions matching its SourceUri or ActionType filter, sorts by
    name on request, refuses both filters together, and drops an action once it is deleted.
    """
    sm = ctx.client("sagemaker")
    first = ctx.unique_name("sim2real-la-a-")
    second = ctx.unique_name("sim2real-la-b-")
    action_type = ctx.unique_name("sim2real-type-")
    uri_first = f"s3://{first}-src/data.csv"
    uri_second = f"s3://{second}-src/data.csv"

    arns = {}
    for name, uri, status in ((first, uri_first, "InProgress"), (second, uri_second, "Completed")):
        resp = sm.create_action(
            ActionName=name,
            Source={"SourceUri": uri, "SourceType": "Dataset"},
            ActionType=action_type,
            Status=status,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: sm.delete_action(ActionName=n), "ResourceNotFound"))
        m = _ACTION_ARN.match(resp["ActionArn"])
        assert m and m.group(1) == ctx.account and m.group(2) == name, (
            f"CreateAction returned an ARN not of the form arn:<partition>:sagemaker:<region>:"
            f"<this account>:action/<name>: {resp['ActionArn']!r}"
        )
        arns[name] = resp["ActionArn"]

    by_uri = _wait_for(
        ctx,
        lambda: _list(sm, SourceUri=uri_first),
        lambda s: first in _names(s),
        "ListActions filtered by the first source URI never listed the first action",
    )
    assert _names(by_uri) == [first], (
        f"the SourceUri filter returned {len(by_uri)} summaries; expected only the first action, "
        f"own names present: {[n for n in _names(by_uri) if n in arns]!r}"
    )
    summary = by_uri[0]
    assert summary["ActionArn"] == arns[first], "the summary's ActionArn is not the created ARN"
    assert summary["Source"]["SourceUri"] == uri_first, (
        f"summary SourceUri {summary['Source'].get('SourceUri')!r}, expected {uri_first!r}"
    )
    assert summary["Source"].get("SourceType") == "Dataset", (
        f"summary SourceType {summary['Source'].get('SourceType')!r}, expected 'Dataset'"
    )
    assert summary["ActionType"] == action_type, (
        f"summary ActionType {summary.get('ActionType')!r}, expected {action_type!r}"
    )
    assert summary["Status"] == "InProgress", f"summary Status {summary.get('Status')!r}"

    by_type = _wait_for(
        ctx,
        lambda: _list(sm, ActionType=action_type, SortBy="Name", SortOrder="Ascending"),
        lambda s: set(_names(s)) >= {first, second},
        "ListActions filtered by the action type never listed both actions",
    )
    assert _names(by_type) == sorted([first, second]), (
        f"the ActionType filter sorted by name ascending returned {_names(by_type)!r}, "
        f"expected {sorted([first, second])!r}"
    )
    descending = _list(sm, ActionType=action_type, SortBy="Name", SortOrder="Descending")
    assert _names(descending) == sorted([first, second], reverse=True), (
        f"sorted by name descending the type filter returned {_names(descending)!r}"
    )
    statuses = {s["ActionName"]: s["Status"] for s in by_type}
    assert statuses == {first: "InProgress", second: "Completed"}, (
        f"statuses in the type-filtered listing: {statuses!r}"
    )

    # Each filter alone succeeded above; the two together are refused.
    code, message = _refusal(lambda: sm.list_actions(SourceUri=uri_second, ActionType=action_type))
    assert (code, message) == (
        "ValidationException", "Either SourceUri or ActionType can be given, but not both."
    ), f"SourceUri with ActionType gave code {code!r} and message {message!r}"

    sm.delete_action(ActionName=first)
    remaining = _wait_for(
        ctx,
        lambda: _list(sm, ActionType=action_type),
        lambda s: first not in _names(s),
        "the deleted action stayed in the type-filtered listing",
    )
    assert _names(remaining) == [second], (
        f"after deleting the first action the type filter returned {_names(remaining)!r}"
    )
    gone = _list(sm, SourceUri=uri_first)
    assert gone == [], f"the deleted action's source URI still lists {len(gone)} summaries"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
