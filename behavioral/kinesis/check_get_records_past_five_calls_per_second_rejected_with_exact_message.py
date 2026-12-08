"""get-records-past-five-calls-per-second-rejected-with-exact-message."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-past-five-calls-per-second-rejected-with-exact-message"
GROUP = "data-plane"
SERVICES = ["kinesis"]

THROTTLE = "ProvisionedThroughputExceededException"
# GetRecords is documented at five calls per second per shard. Waves of ten parallel reads, at
# most eight waves, stop at the first wave that holds a refusal.
_WAVE = 10
_MAX_WAVES = 8
_NOT_READY = frozenset({"ResourceInUseException", "ResourceNotFoundException"})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kds, name: str) -> None:
    kds.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kds.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(5.0, min(default_s, left - 30.0))


def _one_shard(kds, name: str, budget_s: float) -> str:
    """The id of the stream's single shard, polled until the shard list answers."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            shards = kds.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            # The shard list can briefly answer not-found or in-use right after ACTIVE.
            if exc.response["Error"]["Code"] not in _NOT_READY:
                raise
            shards = []
        if shards:
            assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
            return shards[0]["ShardId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"ListShards returned no shard for {budget_s:.0f}s after ACTIVE")
        time.sleep(1.0)


def _read(kds, iterator: str):
    """('ok', [(data, sequence number)...]) or (code, message) for one GetRecords call."""
    try:
        resp = kds.get_records(ShardIterator=iterator, Limit=10)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "ok", [(bytes(r["Data"]), r["SequenceNumber"]) for r in resp["Records"]]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Parallel GetRecords calls past five per second on one shard are refused with
    ProvisionedThroughputExceededException and a message naming the shard, stream and account, and
    the same iterator reads the shard's records again once the rate falls.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetRecords.html
    """
    kds = ctx.client("kinesis")
    single = ctx.client("kinesis", config=Config(retries={"max_attempts": 1, "mode": "standard"}))
    name = ctx.unique_name()
    kds.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}
    )
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kds, name), "ResourceNotFoundException"))
    kds.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard_id = _one_shard(kds, name, _budget(ctx, 60.0))

    written = []
    for i in range(2):
        data = f"rate-{i}-{name}".encode()
        written.append((data, kds.put_record(StreamName=name, Data=data, PartitionKey="k")["SequenceNumber"]))
    iterator = kds.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]

    # Positive control at a paced rate: the iterator reads both records.
    control = ("", [])
    for attempt in range(10):
        control = _read(single, iterator)
        assert control[0] == "ok", f"a single paced GetRecords answered {control!r}"
        if len(control[1]) >= len(written):
            break
        time.sleep(1.0)
    assert control == ("ok", written), f"the paced read returned {control!r}, expected {written!r}"
    # A one-second pause lets the shard's per-second read allowance refill before the burst.
    time.sleep(1.0)

    outcomes: list = []
    with ThreadPoolExecutor(max_workers=_WAVE) as pool:
        for wave in range(_MAX_WAVES):
            outcomes.extend(f.result() for f in [pool.submit(_read, single, iterator)
                                                 for _ in range(_WAVE)])
            if any(o[0] != "ok" for o in outcomes):
                break
    refused = sorted({o for o in outcomes if o[0] != "ok"})
    served = [o for o in outcomes if o[0] == "ok"]
    assert refused, (
        f"{len(outcomes)} GetRecords calls in waves of {_WAVE} on one shard were all served; "
        f"expected {THROTTLE} past five calls per second"
    )
    # The shard serves its documented five reads per second before it refuses any.
    first = outcomes[:_WAVE]
    assert sum(o[0] == "ok" for o in first) >= 5, (
        f"the first wave of {_WAVE} parallel reads served {sum(o[0] == 'ok' for o in first)}; "
        f"expected at least the five a shard allows per second"
    )
    want = (THROTTLE, f"Rate exceeded for Shard - {ctx.account}/{name}/{shard_id}")
    assert refused == [want], f"the refused reads answered {refused!r}, expected only {want!r}"
    assert all(o == ("ok", written) for o in served), (
        f"a served burst read returned {[o for o in served if o != ('ok', written)][:2]!r}; "
        f"every read of one iterator returns the same records"
    )

    # Once the rate falls the identical read is served and returns the same two records.
    again = ("", [])
    for attempt in range(8):
        again = _read(single, iterator)
        if again[0] == "ok":
            break
        assert again == want, f"a backed-off read answered {again!r}"
        time.sleep(min(2.0, 0.5 * 2 ** attempt))
    assert again == ("ok", written), f"the backed-off read returned {again!r}, expected {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
