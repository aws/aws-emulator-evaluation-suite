"""search-deleted-view-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-deleted-view-arn-rejected"
GROUP = "views"
SERVICES = ["resource-explorer-2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message) of the refusal; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _first_refusal(fn, budget_s: float = 60.0):
    """(code, message) of the first refusal ``fn`` meets; still succeeding at the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"still answered after {budget_s}s, expected a refusal: {result!r}")
        time.sleep(2)


def _view_arns(rex) -> set:
    arns: set = set()
    kwargs: dict = {}
    while True:
        page = rex.list_views(**kwargs)
        arns.update(page["Views"])
        if not page.get("NextToken"):
            return arns
        kwargs = {"NextToken": page["NextToken"]}


def _wait_for(read, done, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _index_state(rex) -> str:
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _delete_index(rex, arn: str) -> None:
    rex.delete_index(Arn=arn)
    _wait_for(lambda: _index_state(rex), lambda s: s in ("DELETED", "ABSENT"), "index deletion", 180.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "resource:account-singleton:resource-explorer-index",
)
def run(ctx) -> None:
    """Once a view is deleted, Search naming its ARN is refused as Unauthorized rather than answered
    from the default or another view, while a live view in the same index still serves Search.
    """
    rex = ctx.client("resource-explorer-2")
    # The index is one per Region: create it only where none exists, and delete only one made here.
    if _index_state(rex) in ("ABSENT", "DELETED"):
        index_arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]
        ctx.on_cleanup(lambda: _delete_index(rex, index_arn))
    _wait_for(lambda: _index_state(rex), lambda s: s == "ACTIVE", "index ACTIVE")

    doomed = rex.create_view(ViewName=ctx.unique_name("sim2real-rxdoomed-"), Tags={"sim2real": CHECK})
    doomed_arn = doomed["View"]["ViewArn"]
    ctx.on_cleanup(_teardown(lambda: rex.delete_view(ViewArn=doomed_arn), "UnauthorizedException"))
    kept = rex.create_view(ViewName=ctx.unique_name("sim2real-rxkept-"), Tags={"sim2real": CHECK})
    kept_arn = kept["View"]["ViewArn"]
    ctx.on_cleanup(_teardown(lambda: rex.delete_view(ViewArn=kept_arn), "UnauthorizedException"))

    # positive control: the view about to be deleted serves Search and is the view the answer names
    before = rex.search(QueryString="", ViewArn=doomed_arn, MaxResults=5)
    assert before["ViewArn"] == doomed_arn, f"Search answered from another view: {before['ViewArn']!r}"
    assert isinstance(before["Resources"], list), f"Search returned no Resources list: {before!r}"

    deleted = rex.delete_view(ViewArn=doomed_arn)
    assert deleted["ViewArn"] == doomed_arn, f"DeleteView named another view: {deleted!r}"
    listed = _wait_for(lambda: _view_arns(rex), lambda a: doomed_arn not in a, "deleted view leaving ListViews")
    assert kept_arn in listed, f"the live view is missing from ListViews: {sorted(listed)!r}"

    expected = ("UnauthorizedException", "Unauthorized")
    got = _first_refusal(lambda: rex.search(QueryString="", ViewArn=doomed_arn, MaxResults=5))
    assert got == expected, f"Search with a deleted view's ARN: expected {expected!r}, got {got!r}"
    got_get = _refused(lambda: rex.get_view(ViewArn=doomed_arn))
    assert got_get == expected, f"GetView of the deleted view: expected {expected!r}, got {got_get!r}"

    after = rex.search(QueryString="", ViewArn=kept_arn, MaxResults=5)
    assert after["ViewArn"] == kept_arn, f"Search with the live view answered from {after['ViewArn']!r}"
    assert isinstance(after["Resources"], list), f"Search with the live view returned {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
