"""get-media-continuation-token-over-max-length-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-continuation-token-over-max-length-rejected"
GROUP = "error-semantics"
SERVICES = ["kinesis-video-media"]

# One attempt per GetMedia call: a refusal is the result, and a retry would add load on the stream.
_READ_CONFIG = Config(read_timeout=20, connect_timeout=10, retries={"max_attempts": 1})
_TOKEN_MAX = 128
_LENGTH_REFUSAL = (
    "1 validation error detected: Value at 'startSelector.continuationToken' failed to "
    f"satisfy constraint: Member must have length less than or equal to {_TOKEN_MAX}"
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    resp["Payload"].close()
    raise AssertionError(
        f"GetMedia was expected to be refused but answered HTTP "
        f"{resp['ResponseMetadata']['HTTPStatusCode']}"
    )


def _wait_active(kv, name):
    """Poll DescribeStream until the stream is ACTIVE, bounded by attempts."""
    status = None
    for _ in range(20):
        status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"stream never reached ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMedia refuses a 129-character ContinuationToken on its length, while a 128-character one
    passes the length bound and is refused only as an undecodable token.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_dataplane_StartSelector.html
    """
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-kvm-toklen-")
    stream_arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, Tags={"sim2real": CHECK}
    )["StreamARN"]

    def _delete_stream(arn=stream_arn):
        try:
            kv.delete_stream(StreamARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete_stream)
    assert re.match(
        r"^arn:aws:kinesisvideo:[a-z0-9-]+:\d{12}:stream/" + re.escape(name) + r"/\d+$", stream_arn
    ), f"CreateStream returned an unexpected StreamARN {stream_arn!r}"
    _wait_active(kv, name)

    endpoint = kv.get_data_endpoint(StreamName=name, APIName="GET_MEDIA")["DataEndpoint"]
    assert re.match(r"^https://[^/]+", endpoint), f"GetDataEndpoint returned {endpoint!r}"
    media = ctx.client(
        "kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint), config=_READ_CONFIG
    )

    def get_media(selector):
        return media.get_media(StreamName=name, StartSelector=selector)

    control = get_media({"StartSelectorType": "EARLIEST"})
    control_status = control["ResponseMetadata"]["HTTPStatusCode"]
    control["Payload"].close()
    assert control_status == 200, f"GetMedia(EARLIEST) on the new stream answered {control_status}"

    # Spaced calls stay under the documented five GetMedia calls per second per stream.
    time.sleep(1)
    at_limit = "1" * _TOKEN_MAX
    got = _refusal(lambda: get_media(
        {"StartSelectorType": "CONTINUATION_TOKEN", "ContinuationToken": at_limit}
    ))
    assert got == ("InvalidArgumentException", f"Invalid version :  {at_limit}"), (
        f"a {_TOKEN_MAX}-character token should pass the length bound and fail decoding; got {got!r}"
    )

    time.sleep(1)
    over_limit = "1" * (_TOKEN_MAX + 1)
    got = _refusal(lambda: get_media(
        {"StartSelectorType": "CONTINUATION_TOKEN", "ContinuationToken": over_limit}
    ))
    assert got == ("ValidationException", _LENGTH_REFUSAL), (
        f"a {_TOKEN_MAX + 1}-character token should be refused on its length; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
