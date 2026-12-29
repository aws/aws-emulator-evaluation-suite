"""list-resources-next-token-length-bound."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "list-resources-next-token-length-bound"
GROUP = "next-token-bounds"
SERVICES = ["resource-explorer-2"]

_TOKEN_INVALID = "The specified value for NextToken isn't valid."
_BODY_INVALID = "Invalid request body"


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
    """ListResources takes a NextToken of 1 to 2048 characters: an issued token pages on, a forged
    one inside the bound is refused as an invalid token, and lengths 0 and 2049 fail request
    validation with a different message.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/apireference/API_ListResources.html
    """
    rex = ctx.client("resource-explorer-2")
    # botocore refuses a zero-length NextToken before sending; this client lets it reach AWS.
    unchecked = ctx.client("resource-explorer-2", config=Config(parameter_validation=False))
    _ensure_active_index(ctx, rex)

    marker = ctx.unique_name("sim2real-ntb-")
    lister = _new_view(
        ctx, rex, "sim2real-ntb-list-", CHECK,
        IncludedProperties=[{"Name": "tags"}],
        Filters={"FilterString": f"tag:sim2real={marker}"},
    )
    members = {_new_view(ctx, rex, f"sim2real-ntb-m{i}-", marker) for i in range(2)}

    _wait_for(
        lambda: {r["Arn"] for r in rex.list_resources(ViewArn=lister, MaxResults=25)["Resources"]},
        lambda seen: seen == members,
        ctx, "both marked views listed through the filtered view",
    )

    first = rex.list_resources(ViewArn=lister, MaxResults=1)
    issued = first.get("NextToken")
    assert issued, f"a one-item page over two members carried no NextToken: {first!r}"
    assert 1 <= len(issued) <= 2048, f"the issued NextToken is {len(issued)} characters long"
    second = rex.list_resources(ViewArn=lister, MaxResults=1, NextToken=issued)
    head = {r["Arn"] for r in first["Resources"]}
    tail = {r["Arn"] for r in second["Resources"]}
    assert len(head) == 1 and len(tail) == 1 and head | tail == members, (
        f"the issued token did not page to the other member: first={sorted(head)!r} "
        f"second={sorted(tail)!r} expected={sorted(members)!r}"
    )
    assert second["ViewArn"] == lister, f"second page echoed ViewArn {second.get('ViewArn')!r}"

    for length in (1, 2048):
        got = _refusal(lambda n=length: unchecked.list_resources(
            ViewArn=lister, MaxResults=1, NextToken="Q" * n))
        want = (400, "ValidationException", _TOKEN_INVALID,
                [{"Name": "NextToken", "ValidationIssue": "Invalid"}])
        assert got == want, f"a forged {length}-character NextToken: expected {want!r}, got {got!r}"

    for length in (0, 2049):
        got = _refusal(lambda n=length: unchecked.list_resources(
            ViewArn=lister, MaxResults=1, NextToken="Q" * n))
        want = (400, "ValidationException", _BODY_INVALID, None)
        assert got == want, f"a {length}-character NextToken: expected {want!r}, got {got!r}"


def _refusal(call):
    """(status, code, message, FieldList) of a refused call; raises if the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        resp = exc.response
        return (resp["ResponseMetadata"]["HTTPStatusCode"], resp["Error"]["Code"],
                resp["Error"].get("Message"), resp.get("FieldList"))
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _wait_for(read, done, ctx, what, pause_s=5.0):
    """Re-read until ``done`` holds, within the check's remaining time and 60 reads."""
    last = None
    for _ in range(60):
        last = read()
        if done(last):
            return last
        if (ctx.time_left() or 600.0) < 60:
            break
        time.sleep(pause_s)
    raise AssertionError(f"never observed: {what}; last read {last!r}")


def _new_view(ctx, rex, prefix, tag_value, **options):
    """Create a uniquely named view tagged ``sim2real=<tag_value>``; its delete is registered."""
    arn = rex.create_view(
        ViewName=ctx.unique_name(prefix), Tags={"sim2real": tag_value}, **options
    )["View"]["ViewArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: rex.delete_view(ViewArn=a), "ResourceNotFoundException"))
    return arn


def _ensure_active_index(ctx, rex):
    """Create the Region's index, or use the one already there (one index per Region)."""
    try:
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    else:
        ctx.on_cleanup(lambda a=arn: _remove_index(ctx, rex, a))
    _wait_for(lambda: rex.get_index()["State"], lambda s: s == "ACTIVE", ctx, "index ACTIVE")


def _remove_index(ctx, rex, arn):
    """Delete the index this check created and wait until the Region reports none."""
    _teardown(lambda: rex.delete_index(Arn=arn), "ResourceNotFoundException")()

    def state():
        try:
            return rex.get_index()["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    _wait_for(state, lambda s: s in ("GONE", "DELETED"), ctx, "index deleted")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
