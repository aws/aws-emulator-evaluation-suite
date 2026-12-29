"""get-media-unknown-stream-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-unknown-stream-arn-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis-video-media"]

_READ_CONFIG = Config(read_timeout=30, connect_timeout=10, retries={"max_attempts": 1})


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMedia for a well-formed StreamARN naming a stream this account never created answers
    HTTP 404 with ResourceNotFoundException, while the same call on the check's own stream is 200."""
    kv = ctx.client("kinesisvideo")
    own = ctx.unique_name("sim2real-kvm-known-")
    arn = kv.create_stream(StreamName=own, DataRetentionInHours=1, MediaType="video/h264",
                           Tags={"sim2real": CHECK})["StreamARN"]

    def _drop():
        try:
            kv.delete_stream(StreamARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    shape = (rf"arn:aws[a-z-]*:kinesisvideo:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
             rf":stream/{re.escape(own)}/[0-9]+")
    assert re.fullmatch(shape, arn), (
        "CreateStream returned a StreamARN not of the form "
        "arn:<partition>:kinesisvideo:<region>:<account>:stream/<name>/<digits>"
    )
    _wait_active(ctx, kv, arn)

    endpoint = kv.get_data_endpoint(StreamARN=arn, APIName="GET_MEDIA")["DataEndpoint"]
    media = ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint),
                       config=_READ_CONFIG)
    selector = {"StartSelectorType": "EARLIEST"}

    control = media.get_media(StreamARN=arn, StartSelector=selector)
    control["Payload"].close()
    status = control["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"GetMedia on the check's own stream answered {status!r}, expected 200"

    prefix, _, created = arn.rpartition("/")
    assert created.isdigit(), f"stream ARN does not end in a numeric creation suffix: {arn!r}"
    ghost_name = ctx.unique_name("sim2real-kvm-never-")
    ghost = f"{prefix.rpartition('/')[0]}/{ghost_name}/{created}"
    try:
        result = media.get_media(StreamARN=ghost, StartSelector=selector)
    except ClientError as exc:
        error = exc.response["Error"]
        got = (exc.response["ResponseMetadata"]["HTTPStatusCode"], error["Code"], error["Message"])
    else:
        result["Payload"].close()
        raise AssertionError(f"GetMedia on a never-created stream ARN succeeded: {result!r}")
    expected = (404, "ResourceNotFoundException", "The requested stream is not found or not active.")
    assert got == expected, f"GetMedia on a never-created stream ARN gave {got!r}, expected {expected!r}"

    names = set()
    for page in kv.get_paginator("list_streams").paginate(
        StreamNameCondition={"ComparisonOperator": "BEGINS_WITH", "ComparisonValue": ghost_name}
    ):
        names.update(s["StreamName"] for s in page["StreamInfoList"])
    assert ghost_name not in names, f"the refused read created stream {ghost_name!r}: {names!r}"


def _wait_active(ctx, kv, arn):
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    while True:
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"own stream stayed {status!r} instead of becoming ACTIVE")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
