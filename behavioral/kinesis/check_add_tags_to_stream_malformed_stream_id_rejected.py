"""add-tags-to-stream-malformed-stream-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-malformed-stream-id-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

# Underscores never satisfy the StreamId pattern of twenty lowercase alphanumerics, a hyphen
# and three more.
_MALFORMED_ID = "not_a_stream_id"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_stream(kin, name):
    """Delete the stream and wait until it is gone."""
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _tags_of(kin, name):
    return {t["Key"]: t["Value"] for t in kin.list_tags_for_stream(StreamName=name)["Tags"]}


def _await_tags(kin, name, want):
    """Poll ListTagsForStream until it reports exactly ``want``."""
    seen = None
    for attempt in range(10):
        seen = _tags_of(kin, name)
        if seen == want:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"ListTagsForStream reported {seen!r}, expected {want!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddTagsToStream refuses a StreamId that does not match its pattern and stores none of the
    request's tags; the identical request without the StreamId tags the stream.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-sid-")
    base = {"sim2real": CHECK}
    extra = {"cost-centre": "ledger-7"}

    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=base,
    )
    ctx.on_cleanup(lambda: _drop_stream(kin, name))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    _await_tags(kin, name, base)

    got = _refusal(lambda: kin.add_tags_to_stream(StreamName=name, StreamId=_MALFORMED_ID, Tags=extra))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{_MALFORMED_ID}' at 'streamId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-z0-9]{20}-[a-z0-9]{3}",
    ), f"a malformed StreamId was answered with {got!r}"

    held = _tags_of(kin, name)
    assert held == base, f"the refused request still changed the stream's tags to {held!r}"

    kin.add_tags_to_stream(StreamName=name, Tags=extra)
    final = _await_tags(kin, name, {**base, **extra})
    assert final["cost-centre"] == "ledger-7", f"the control tag reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
