"""list-tags-for-resource-arn-over-2048-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-arn-over-2048-chars-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

# A documentation account id keeps the refused ARNs free of the caller's own account.
_PLACEHOLDER_ACCOUNT = "111122223333"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_stream(kin, name):
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _tag_pairs(kin, arn, want):
    """Poll ListTagsForResource on ``arn`` until it reports the ``want`` pairs; return them."""
    seen = None
    for attempt in range(10):
        seen = {t["Key"]: t["Value"] for t in kin.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if seen == want:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"ListTagsForResource reported {seen!r}, expected {want!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource refuses a ResourceARN longer than 2048 characters on length alone, while a
    2048-character ARN passes the length bound and the stream's real ARN still lists its tags.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-ltfr-len-")
    marker = {"sim2real": CHECK, "probe": "arn-length"}

    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=marker,
    )
    ctx.on_cleanup(lambda: _drop_stream(kin, name))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    assert _tag_pairs(kin, arn, marker) == marker

    head = f"arn:aws:kinesis:{ctx.region}:{_PLACEHOLDER_ACCOUNT}:stream/"
    too_long = head + "q" * (2049 - len(head))
    at_limit = head + "q" * (2048 - len(head))
    assert (len(too_long), len(at_limit)) == (2049, 2048), "test ARNs were built at the wrong lengths"

    got = _refusal(lambda: kin.list_tags_for_resource(ResourceARN=too_long))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'resourceARN' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    ), f"a 2049-character ResourceARN was answered with {got[0]!r}: {got[1][-200:]!r}"

    # At exactly 2048 characters the length bound holds, so the refusal moves to the ARN's
    # format: the stream name inside it is longer than any stream name can be.
    got = _refusal(lambda: kin.list_tags_for_resource(ResourceARN=at_limit))
    assert got == ("InvalidArgumentException", "The format of the resource ARN is invalid."), (
        f"a 2048-character ResourceARN was answered with {got!r}, expected the format refusal"
    )

    after = _tag_pairs(kin, arn, marker)
    assert after == marker, f"the stream's tags changed to {after!r} after the refused reads"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
