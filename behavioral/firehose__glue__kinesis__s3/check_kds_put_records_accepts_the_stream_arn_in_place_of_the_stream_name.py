"""kds-put-records-accepts-the-stream-arn-in-place-of-the-stream-name."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-put-records-accepts-the-stream-arn-in-place-of-the-stream-name"
GROUP = "kds-source-stream"
SERVICES = ["kinesis"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises AssertionError if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _mint_stream(ctx) -> tuple[str, str]:
    """A fresh provisioned Kinesis source stream; returns (name, arn)."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-")
    ctx.on_cleanup(lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True))
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})

    def _views() -> tuple[str, str]:
        """(StreamStatus, the code list_shards raises by NAME, or "ok")."""
        status = kin.describe_stream_summary(
            StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        try:
            kin.list_shards(StreamName=name)
        except ClientError as exc:
            return status, exc.response["Error"]["Code"]
        return status, "ok"

    # list_shards by name can raise ResourceInUseException briefly after the summary reports
    # ACTIVE, so both views are polled together.
    _poll(_views, lambda got: got == ("ACTIVE", "ok"),
          timeout_s=180.0, interval_s=3.0,
          description=f"kinesis stream {name} is ACTIVE and resolves by name on the data plane")
    return name, kin.describe_stream_summary(
        StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Kinesis PutRecords by StreamName, StreamARN or both reaches the same shard in write order;
    with neither, the service rejects the request with the exact InvalidArgumentException.
    """
    kin = ctx.client("kinesis")
    stream_name, stream_arn = _mint_stream(ctx)

    by_name = kin.put_records(StreamName=stream_name, Records=[
        {"Data": b'{"id":"by-name"}\n', "PartitionKey": "pk"}])
    by_arn = kin.put_records(StreamARN=stream_arn, Records=[
        {"Data": b'{"id":"by-arn"}\n', "PartitionKey": "pk"}])
    by_both = kin.put_records(StreamName=stream_name, StreamARN=stream_arn, Records=[
        {"Data": b'{"id":"by-both"}\n', "PartitionKey": "pk"}])
    for label, response in (("name", by_name), ("arn", by_arn), ("both", by_both)):
        assert response["FailedRecordCount"] == 0, (
            f"the write by {label} failed: {response['Records']!r}"
        )

    shard = kin.list_shards(StreamARN=stream_arn)["Shards"][0]["ShardId"]
    assert {r["ShardId"] for r in by_name["Records"]} == {shard}, (
        f"the write by name reports shard {by_name['Records'][0]['ShardId']!r}, the stream's only "
        f"shard is {shard!r}"
    )
    assert {r["ShardId"] for r in by_arn["Records"]} == {shard}, (
        f"the write by ARN reports shard {by_arn['Records'][0]['ShardId']!r}, expected {shard!r}"
    )

    iterator = kin.get_shard_iterator(
        StreamARN=stream_arn, ShardId=shard,
        ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    drained: list[dict] = []
    state = {"iterator": iterator}

    def _drain() -> list[dict]:
        page = kin.get_records(ShardIterator=state["iterator"], Limit=50)
        state["iterator"] = page["NextShardIterator"]
        drained.extend(page["Records"])
        return drained

    got = _poll(_drain, lambda records: len(records) >= 3,
                timeout_s=120.0, interval_s=2.0,
                description="all three routes' records were readable from the one shard")
    ids = [json.loads(r["Data"])["id"] for r in got]
    assert ids == ["by-name", "by-arn", "by-both"], (
        f"the shard holds {ids!r}; all three reference identities must reach the same stream in "
        f"the order they were written"
    )

    # botocore marks neither field required, so this request reaches the service.
    code, message = _error(lambda: kin.put_records(
        Records=[{"Data": b"{}\n", "PartitionKey": "pk"}]))
    assert code == "InvalidArgumentException", (
        f"PutRecords with neither StreamName nor StreamARN raised {code!r}, expected "
        f"InvalidArgumentException from the service"
    )
    want = "Stream arn and stream name can't be empty at the same time"
    assert message == want, (
        f"PutRecords with neither reference said {message!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
