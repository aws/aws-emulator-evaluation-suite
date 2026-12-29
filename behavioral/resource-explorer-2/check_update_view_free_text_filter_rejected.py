"""update-view-free-text-filter-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-view-free-text-filter-rejected"
GROUP = "validation"
SERVICES = ["resource-explorer-2"]


def _safe(remove, *missing):
    """Wrap a delete for cleanup; it swallows only the listed not-found codes."""

    def _call():
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _call


def _await(read, accept, span_s, step_s=2.0):
    """Poll read() until accept(value); raise with the value last seen when span_s elapses."""
    limit = time.monotonic() + span_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() >= limit:
            raise AssertionError(f"still waiting after {span_s:.0f}s; saw {value!r}")
        time.sleep(step_s)


def _refusal(call):
    """(code, message) of the error call() raises; a success raises AssertionError instead."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _status(rex):
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "MISSING"
        raise


def _with_index(ctx, rex):
    """Ensure the Region has an ACTIVE index; one created here is deleted at the end."""
    if _status(rex) in ("MISSING", "DELETED"):
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _remove():
            _safe(lambda: rex.delete_index(Arn=arn), "ResourceNotFoundException")()
            _await(lambda: _status(rex), lambda s: s in ("MISSING", "DELETED"), 180.0)

        ctx.on_cleanup(_remove)
    _await(lambda: _status(rex), lambda s: s == "ACTIVE", 180.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """UpdateView refuses a filter holding a free-text keyword with ValidationException, and the
    view keeps the filter set by the accepted update before it.
    """
    rex = ctx.client("resource-explorer-2")
    _with_index(ctx, rex)

    view_name = ctx.unique_name("sim2real-rexupd-")
    view_arn = rex.create_view(
        ViewName=view_name,
        Filters={"FilterString": "service:sqs"},
        Tags={"sim2real": CHECK},
    )["View"]["ViewArn"]
    ctx.on_cleanup(_safe(lambda: rex.delete_view(ViewArn=view_arn), "ResourceNotFoundException"))
    view_shape = (
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/{re.escape(view_name)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert re.fullmatch(view_shape, view_arn), f"expected CreateView to return the view's own ARN, got {view_arn!r}"

    accepted = rex.update_view(ViewArn=view_arn, Filters={"FilterString": "resourcetype:sqs:queue"})["View"]
    assert accepted["Filters"]["FilterString"] == "resourcetype:sqs:queue", (
        f"expected the accepted update to echo its filter, got {accepted['Filters']!r}"
    )

    keyword = "orders"
    got = _refusal(lambda: rex.update_view(
        ViewArn=view_arn, Filters={"FilterString": f"resourcetype:sqs:queue {keyword}"}
    ))
    expected = (
        "ValidationException",
        f"The provided filter is not valid for the specified view. Invalid filter string: {keyword}",
    )
    assert got == expected, f"expected {expected!r} for a free-text keyword in a view filter, got {got!r}"

    def _stored():
        return rex.get_view(ViewArn=view_arn)["View"]["Filters"]["FilterString"]

    kept = _await(_stored, lambda f: f == "resourcetype:sqs:queue", 60.0)
    assert kept == "resourcetype:sqs:queue", f"expected the refused update to leave the filter, got {kept!r}"

    again = rex.update_view(ViewArn=view_arn, Filters={"FilterString": "service:sqs"})["View"]
    assert again["Filters"]["FilterString"] == "service:sqs", (
        f"expected a filter-only update to be accepted after the refusal, got {again['Filters']!r}"
    )
    stored = _await(_stored, lambda f: f == "service:sqs", 60.0)
    assert stored == "service:sqs", f"expected GetView to read the accepted filter back, got {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
