"""get-channel-not-found-until-put-rows-creates-the-default-channel."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-channel-not-found-until-put-rows-creates-the-default-channel"
GROUP = "streaming-ingest"
SERVICES = ["s3tables"]

_SCHEMA = {
    "fields": [
        {"name": "order_no", "type": "int", "required": True},
        {"name": "item", "type": "string", "required": False},
    ]
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_table(s3t, bucket_arn: str, namespace: str, name: str, ctx) -> str:
    arn = s3t.create_table(
        tableBucketARN=bucket_arn, namespace=namespace, name=name, format="ICEBERG",
        metadata={"iceberg": {"schema": _SCHEMA}},
    )["tableARN"]
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_table(tableBucketARN=bucket_arn, namespace=namespace, name=name),
        "NotFoundException"))
    return arn


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRows creates the default channel only on the table it writes to: that table's channel
    reads active, while a sibling table in the same namespace still has none and is refused NotFound.
    """
    s3t = ctx.client("s3tables")
    bucket_name = ctx.unique_name("sim2real-behav-chan-")
    namespace = "orders"

    bucket_arn = s3t.create_table_bucket(name=bucket_name)["arn"]
    ctx.on_cleanup(_teardown(lambda: s3t.delete_table_bucket(tableBucketARN=bucket_arn),
                             "NotFoundException"))
    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=[namespace])
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_namespace(tableBucketARN=bucket_arn, namespace=namespace),
        "NotFoundException"))
    written_arn = _make_table(s3t, bucket_arn, namespace, "written", ctx)
    idle_arn = _make_table(s3t, bucket_arn, namespace, "idle", ctx)

    rows = [{"order_no": n, "item": f"widget-{n}"} for n in (1, 2)]
    payload = "".join(json.dumps(r) + "\n" for r in rows).encode()
    put = s3t.put_rows(tableARN=written_arn, payloadFormat="JSON", payload=payload)
    assert put["acceptedRows"] == len(rows), (
        f"PutRows accepted {put['acceptedRows']!r} of {len(rows)} rows"
    )

    # The channel the first write creates may take a moment to become readable.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(20.0, min(60.0, left - 60.0)))
    while True:
        try:
            channel = s3t.get_channel(tableARN=written_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    assert channel["state"] == "active", f"the default channel reads state {channel['state']!r}"
    buffered = channel["approximateNumberOfBufferedRows"]
    assert isinstance(buffered, int) and 0 <= buffered <= len(rows), (
        f"approximateNumberOfBufferedRows is {buffered!r}; at most {len(rows)} rows were written"
    )
    assert "errorCode" not in channel and "errorMessage" not in channel, (
        f"an active channel reports an error: {channel.get('errorCode')!r} "
        f"{channel.get('errorMessage')!r}"
    )
    named = s3t.get_channel(tableARN=written_arn, channelId="default")
    assert named["state"] == "active", (
        f"naming the default channel explicitly read state {named['state']!r}"
    )

    code, message = _refusal(lambda: s3t.get_channel(tableARN=idle_arn))
    assert code == "NotFoundException", (
        f"GetChannel on the sibling table no rows reached answered {code!r} ({message!r})"
    )
    assert message == "The request was rejected because the specified channel could not be found.", (
        f"GetChannel on the untouched sibling carried message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
