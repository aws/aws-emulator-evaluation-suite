"""kinesis-list-streams-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-list-streams-in-a-not-opted-in-region-rejected"
GROUP = "stream-inventory-region-sweep"
SERVICES = ["ec2", "kinesis"]


def _refused_with(call) -> tuple:
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was answered instead of refused: {out!r}")


def _stream_names(kinesis) -> set:
    return {n for page in kinesis.get_paginator("list_streams").paginate() for n in page["StreamNames"]}


def _remove_stream(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreams in a Region the account has not opted in to is refused with
    UnrecognizedClientException; in the account's Region it lists the ACTIVE stream the check made.
    """
    unopted = sorted(r["RegionName"] for r in ctx.client("ec2").describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"])
    assert unopted, "DescribeRegions found no not-opted-in Region"
    assert ctx.region not in unopted, f"{ctx.region!r} is listed as not-opted-in"

    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-optin-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": name})
    ctx.on_cleanup(lambda n=name: _remove_stream(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary["StreamARN"] == f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{name}", (
        f"the stream ARN is {summary['StreamARN']!r}")
    assert name in _stream_names(kinesis), f"ListStreams in {ctx.region} does not list {name!r}"

    code, text = _refused_with(lambda: ctx.client("kinesis", region=unopted[-1]).list_streams())
    assert (code, text) == ("UnrecognizedClientException", "The security token included in the request is invalid."), (
        f"ListStreams in the not-opted-in Region {unopted[-1]!r} raised {code!r}: {text!r}")

    status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
    assert status == "ACTIVE", f"after the refused call the stream is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
