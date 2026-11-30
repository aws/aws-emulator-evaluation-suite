"""list-streams-exclusive-start-name-off-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-streams-exclusive-start-name-off-pattern-rejected"
GROUP = "pagination"
SERVICES = ["kinesis"]

_OFF_PATTERN = "sim2real start*name"


def _refusal(call):
    """The (code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {out!r}")


def _stream_remover(kinesis, name):
    """Delete stream ``name`` and wait until it is gone; only not-found counts as already gone."""

    def remove() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
        )

    return remove


def _names_after(kinesis, start):
    """Every stream name ListStreams returns after ``start``, following HasMoreStreams."""
    names: list[str] = []
    cursor = start
    for _ in range(200):
        page = kinesis.list_streams(ExclusiveStartStreamName=cursor, Limit=100)
        names.extend(page["StreamNames"])
        if not page["HasMoreStreams"] or not page["StreamNames"]:
            return names
        cursor = page["StreamNames"][-1]
    raise AssertionError(f"ListStreams still had more streams after 200 pages from {start!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreams refuses an ExclusiveStartStreamName outside the stream-name pattern, while a
    legal start name lists only the streams that sort after it.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-lsx-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_stream_remover(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    got = _refusal(lambda: kinesis.list_streams(ExclusiveStartStreamName=_OFF_PATTERN))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_OFF_PATTERN}' at 'exclusiveStartStreamName' "
        "failed to satisfy constraint: Member must satisfy regular expression pattern: "
        "[a-zA-Z0-9_.-]+",
    )
    assert got == want, f"an off-pattern start name gave {got!r}, expected {want!r}"

    # The legal neighbour: the stream's own name minus its last character sorts just before it.
    before = _names_after(kinesis, name[:-1])
    assert name in before, (
        f"the stream was missing from ListStreams after a start name that sorts before it; "
        f"{len(before)} name(s) came back"
    )
    unordered = [n for n in before if n <= name[:-1]]
    assert unordered == [], f"ListStreams returned names not after the start name: {unordered!r}"

    after = _names_after(kinesis, name)
    assert name not in after, "ListStreams returned the start name itself, which is exclusive"

    summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", (
        f"the stream was {summary['StreamStatus']!r} after the refused listing, expected 'ACTIVE'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
