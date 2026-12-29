"""list-sinks-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sinks-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["oam"]

# A token of plausible shape that ListSinks never handed out.
_UNISSUED = "c2ltMnJlYWwtdG9rZW4tbmV2ZXItaXNzdWVk"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _open_sink(oam, name):
    """CreateSink, waiting out a sink another caller holds in this Region (one sink per Region)."""
    pause = 2.0
    for attempt in range(10):
        try:
            return oam.create_sink(Name=name, Tags={"sim2real": CHECK})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceQuotaExceededException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _close_sink(oam, arn):
    try:
        oam.delete_sink(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _own_entries(oam, arn):
    found, token = [], None
    while True:
        page = oam.list_sinks(**({"NextToken": token} if token else {}))
        found.extend(i for i in page["Items"] if i["Arn"] == arn)
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:oam-sink")
def run(ctx) -> None:
    """ListSinks refuses a NextToken it never issued with ValidationException instead of
    restarting the listing, while the same call without the token lists the caller's sink.
    """
    oam = ctx.client("oam")
    name = ctx.unique_name("sim2real-oamtok-")
    arn = _open_sink(oam, name)["Arn"]
    ctx.on_cleanup(lambda a=arn: _close_sink(oam, a))

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while not _own_entries(oam, arn):
        if time.monotonic() > deadline:
            raise AssertionError("the new sink never appeared in ListSinks")
        time.sleep(2.0)

    got = _refusal(lambda: oam.list_sinks(NextToken=_UNISSUED))
    assert got == ("ValidationException", "Invalid pagination token"), f"unissued NextToken answered {got!r}"

    paged = _refusal(lambda: oam.list_sinks(MaxResults=1, NextToken=_UNISSUED))
    assert paged == got, f"with MaxResults=1 the unissued token answered {paged!r}, without it {got!r}"

    own = _own_entries(oam, arn)
    assert [i["Name"] for i in own] == [name], f"the control listing holds {own!r} for the sink"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
