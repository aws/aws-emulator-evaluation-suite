"""get-media-unknown-start-selector-type-rejected."""
from __future__ import annotations

import re
import time
import urllib.parse

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-unknown-start-selector-type-rejected"
GROUP = "overly-permissive"
SERVICES = ["kinesis-video-media"]

_READ_CFG = Config(read_timeout=30, connect_timeout=10, retries={"max_attempts": 1})


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMedia refuses a StartSelectorType outside its six documented values with a
    ValidationException naming the enum set, while EARLIEST on the same stream is served.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_dataplane_StartSelector.html
    """
    kv = ctx.client("kinesisvideo")
    _, arn = _new_stream(ctx, kv, "sim2real-kvm-selector-")
    media = _media_client(ctx, kv, arn)

    status, content_type, _ = _read(media, arn, {"StartSelectorType": "EARLIEST"})
    assert (status, content_type) == (200, "video/webm"), (
        f"EARLIEST must be served as 200 video/webm, got {status!r} {content_type!r}"
    )

    got = _refusal(lambda: media.get_media(
        StreamARN=arn, StartSelector={"StartSelectorType": "OLDEST"}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'startSelector.startSelectorType' failed to "
        "satisfy constraint: Member must satisfy enum value set: [PRODUCER_TIMESTAMP, "
        "CONTINUATION_TOKEN, EARLIEST, NOW, FRAGMENT_NUMBER, SERVER_TIMESTAMP]",
    ), f"unexpected refusal of StartSelectorType OLDEST: {got!r}"

    status, content_type, _ = _read(media, arn, {"StartSelectorType": "EARLIEST"})
    assert (status, content_type) == (200, "video/webm"), (
        f"EARLIEST must still be served after the refusal, got {status!r} {content_type!r}"
    )


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; anything but the resource's not-found code raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _new_stream(ctx, kv, prefix):
    """Create a one-hour-retention stream, register its delete and wait for ACTIVE."""
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264", Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a),
                             "ResourceNotFoundException"))
    arn_form = (f"arn:[^:]+:kinesisvideo:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                f"stream/{re.escape(name)}/[0-9]+")
    assert isinstance(arn, str) and re.fullmatch(arn_form, arn), (
        f"CreateStream StreamARN {arn!r} is not this account's stream ARN for {name!r}"
    )
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return name, arn
        time.sleep(2)
    raise AssertionError(f"stream {name!r} did not reach ACTIVE; last status {status!r}")


def _media_client(ctx, kv, arn):
    endpoint = _data_endpoint(kv, arn, "GET_MEDIA")
    return ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint),
                      config=_READ_CFG)


def _data_endpoint(kv, arn, api_name):
    """The DataEndpoint GetDataEndpoint names for ``api_name``: an absolute URL with a host."""
    endpoint = kv.get_data_endpoint(StreamARN=arn, APIName=api_name)["DataEndpoint"]
    parts = urllib.parse.urlparse(endpoint) if isinstance(endpoint, str) else None
    assert parts and parts.scheme in ("https", "http") and parts.hostname and (
        parts.path in ("", "/") and not parts.query and endpoint == endpoint.strip()
    ), f"GetDataEndpoint {api_name} DataEndpoint {endpoint!r} is not an absolute http(s) URL"
    return endpoint


def _read(media, arn, selector):
    """GetMedia's HTTP status, ContentType and the whole served document."""
    resp = media.get_media(StreamARN=arn, StartSelector=selector)
    body = resp["Payload"]
    try:
        data = body.read()
    finally:
        body.close()
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["ContentType"], data


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
