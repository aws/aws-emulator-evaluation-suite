"""list-tags-for-stream-exclusive-start-key-over-128-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-stream-exclusive-start-key-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]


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


def _all_keys(kin, name, want):
    """Poll an unpaged ListTagsForStream until it reports every key in ``want``."""
    seen = None
    for attempt in range(10):
        seen = {t["Key"] for t in kin.list_tags_for_stream(StreamName=name)["Tags"]}
        if seen == want:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"stream tag keys are {sorted(seen)!r}, expected {sorted(want)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForStream refuses an ExclusiveStartTagKey of 129 characters or of none, and resumes
    after a 128-character start key with exactly the tags whose keys sort after it.
    """
    kin = ctx.client("kinesis")
    # The SDK checks the lower bound itself; its validation is off so the empty key reaches AWS.
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-startkey-")
    pivot = "m" * 128
    stored = {"sim2real": CHECK, "alpha": "1", pivot: "2", "zulu": "3"}

    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=stored,
    )
    ctx.on_cleanup(lambda: _drop_stream(kin, name))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    _all_keys(kin, name, set(stored))

    page = kin.list_tags_for_stream(StreamName=name, ExclusiveStartTagKey=pivot)
    resumed = [t["Key"] for t in page["Tags"]]
    expected = sorted(k for k in stored if k > pivot)
    assert resumed == expected, f"resuming after the 128-character key returned {resumed!r}, expected {expected!r}"
    assert page["HasMoreTags"] is False, f"the resumed page reports HasMoreTags {page['HasMoreTags']!r}"

    over = "m" * 129
    got = _refusal(lambda: kin.list_tags_for_stream(StreamName=name, ExclusiveStartTagKey=over))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'exclusiveStartTagKey' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    ), f"a 129-character ExclusiveStartTagKey was answered with {got[0]!r}: {got[1][-160:]!r}"

    got = _refusal(lambda: unchecked.list_tags_for_stream(StreamName=name, ExclusiveStartTagKey=""))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '' at 'exclusiveStartTagKey' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    ), f"an empty ExclusiveStartTagKey was answered with {got!r}"

    whole = _all_keys(kin, name, set(stored))
    assert whole == set(stored), f"the stream's tag keys changed to {sorted(whole)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
