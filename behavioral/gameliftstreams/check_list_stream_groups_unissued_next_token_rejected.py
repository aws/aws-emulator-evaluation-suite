"""list-stream-groups-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-groups-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]

# Shaped like an opaque continuation token, but never handed out by the service.
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLWNvbnRpbnVhdGlvbg=="


def _stable(message):
    """The message without the per-request ``(Internal ID: ...)`` suffix the service appends."""
    head, sep, tail = message.rpartition(" (Internal ID: ")
    assert sep and tail.endswith(")"), f"message lacks its '(Internal ID: ...)' suffix: {message!r}"
    return head


def _refusal(call):
    """``(code, stable message)`` of the refusal ``call()`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _stable(err.get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _issue_delete(gls, arn, budget_s=900.0):
    """Send DeleteStreamGroup once the group has left ACTIVATING; return when it is accepted."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = gls.get_stream_group(Identifier=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETING":
            return
        if status in ("ACTIVE", "ACTIVE_WITH_ERRORS", "ERROR", "EXPIRED"):
            try:
                gls.delete_stream_group(Identifier=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream group still {status!r} after {budget_s:.0f}s; not deleted")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _wait_gone(gls, arn, budget_s=1500.0):
    """Poll GetStreamGroup until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            gls.get_stream_group(Identifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream group still present {budget_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _poll(read, done, what, budget_s=120.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _walk(gls):
    """Every stream group id, following the issued NextToken one item at a time."""
    ids, token, pages = [], None, 0
    while True:
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = gls.list_stream_groups(**kwargs)
        pages += 1
        assert len(page["Items"]) <= 1, f"MaxResults=1 page held {len(page['Items'])} items"
        ids.extend(item["Id"] for item in page["Items"])
        token = page.get("NextToken")
        if not token:
            return ids
        assert pages < 90, f"listing did not end after {pages} one-item pages"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreamGroups continues from a NextToken it issued, reaching both of two stream groups,
    and refuses a NextToken it never issued with ValidationException.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ListStreamGroups.html
    """
    gls = ctx.client("gameliftstreams")
    own, arns = [], []
    for n in range(2):
        made = gls.create_stream_group(
            Description=ctx.unique_name(f"sim2real-pg{n}")[:80],
            StreamClass="gen6n_small",
            LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 12}],
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda a=made["Arn"]: (_issue_delete(gls, a), _wait_gone(gls, a)))
        own.append(made["Id"])
        arns.append(made["Arn"])

    first = gls.list_stream_groups(MaxResults=1)
    issued = first.get("NextToken")
    assert len(first["Items"]) == 1 and issued, (
        f"with two stream groups, a one-item page must carry a NextToken; got {first!r}"
    )
    resumed = gls.list_stream_groups(MaxResults=1, NextToken=issued)
    assert len(resumed["Items"]) == 1, f"the issued token resumed to {resumed['Items']!r}"
    assert resumed["Items"][0]["Id"] != first["Items"][0]["Id"], (
        "the issued token resumed at the item it was issued after"
    )

    ids = _poll(lambda: _walk(gls), lambda seen: all(sg in seen for sg in own), "both groups listed")
    for sg in own:
        assert ids.count(sg) == 1, f"own stream group listed {ids.count(sg)} times across pages"

    got = _refusal(lambda: gls.list_stream_groups(MaxResults=1, NextToken=_FORGED_TOKEN))
    expected = (
        "ValidationException",
        "'NextToken' pagination value does not match a previously returned value "
        "from the same operation",
    )
    assert got == expected, (
        f"an unissued NextToken was answered with {got!r}"
    )

    again = gls.list_stream_groups(MaxResults=1, NextToken=issued)
    assert len(again["Items"]) == 1, (
        f"the issued token stopped resuming after the refusal: {again['Items']!r}"
    )

    for arn in arns:
        _issue_delete(gls, arn)
    for arn in arns:
        _wait_gone(gls, arn)
    after = _poll(lambda: _walk(gls), lambda seen: not set(own) & set(seen), "both groups unlisted")
    assert not set(own) & set(after), "a deleted stream group is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
