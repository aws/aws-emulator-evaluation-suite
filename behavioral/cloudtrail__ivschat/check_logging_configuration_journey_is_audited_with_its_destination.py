"""logging-configuration-journey-is-audited-with-its-destination."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logging-configuration-journey-is-audited-with-its-destination"
GROUP = "eventing"
SERVICES = ["cloudtrail", "ivschat", "s3"]

_SOURCE = "ivschat.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_STATE_BUDGET_S = 120.0
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 30.0


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object the bucket holds, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _settle(ivschat, arn: str, want: str) -> dict:
    """Poll GetLoggingConfiguration until its state is ``want``; raise when the budget runs out."""
    stop = time.monotonic() + _STATE_BUDGET_S
    while True:
        cfg = ivschat.get_logging_configuration(identifier=arn)
        if cfg["state"] == want:
            return cfg
        if time.monotonic() > stop:
            raise AssertionError(f"logging configuration stayed {cfg['state']!r}, never {want!r}")
        time.sleep(2.0)


def _delete_config_and_wait(ivschat, arn: str) -> None:
    """Delete the configuration and wait until a read says it is gone, so its bucket outlives it."""
    try:
        ivschat.delete_logging_configuration(identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + _STATE_BUDGET_S
    while True:
        try:
            ivschat.get_logging_configuration(identifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("logging configuration still readable after its delete")
        time.sleep(2.0)


def _records(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """ivschat event-history records for ``ids``, by request id; a throttled lookup returns none."""
    got: dict[str, dict] = {}
    try:
        for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        ):
            for ev in page["Events"]:
                rec = json.loads(ev["CloudTrailEvent"])
                if rec.get("requestID") in ids:
                    got[rec["requestID"]] = rec
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return got


def _poll_records(ct, since: datetime.datetime, ids: set[str]) -> dict[str, dict]:
    """Look up until every id has a record, the pause growing from 2 s to a 30 s ceiling."""
    stop = time.monotonic() + _DELIVERY_BUDGET_S
    pause = _FIRST_PAUSE_S
    got = _records(ct, since, ids)
    while set(got) != ids:
        if time.monotonic() > stop:
            names = sorted(r["eventName"] for r in got.values())
            raise AssertionError(f"in {_DELIVERY_BUDGET_S:.0f} s CloudTrail delivered only {names}")
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        got = _records(ct, since, ids)
    return got


@tags("axis:happy-path", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating, reading, listing, renaming and deleting an S3-bound logging configuration emits one
    ivschat management event per call; each call that takes the configuration names it, and the
    create names its bucket destination.

    Reference: https://docs.aws.amazon.com/ivs/latest/LowLatencyUserGuide/cloudtrail.html
    """
    ivschat, ct, s3 = ctx.client("ivschat"), ctx.client("cloudtrail"), ctx.client("s3")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    bucket = ctx.unique_name("sim2real-ct-chatlog-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first_name = ctx.unique_name("sim2real-ct-logcfg-")
    created = ivschat.create_logging_configuration(
        name=first_name,
        destinationConfiguration={"s3": {"bucketName": bucket}},
        tags={"sim2real": CHECK},
    )
    arn = created["arn"]
    ctx.on_cleanup(lambda a=arn: _delete_config_and_wait(ivschat, a))
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:ivschat:{re.escape(ctx.region)}:{ctx.account}"
        r":logging-configuration/[A-Za-z0-9]{12}",
        arn,
    ), f"CreateLoggingConfiguration returned an ARN of another shape ({len(arn)} chars)"
    assert arn.endswith(f"/{created['id']}"), (
        "CreateLoggingConfiguration ARN does not end in the id it returned"
    )
    _settle(ivschat, arn, "ACTIVE")

    read = ivschat.get_logging_configuration(identifier=arn)
    listed = ivschat.list_logging_configurations(maxResults=50)
    second_name = ctx.unique_name("sim2real-ct-logcfg-renamed-")
    renamed = ivschat.update_logging_configuration(identifier=arn, name=second_name)
    _settle(ivschat, arn, "ACTIVE")
    final = ivschat.get_logging_configuration(identifier=arn)
    assert final["name"] == second_name, f"rename read back as {final['name']!r}"
    deleted = ivschat.delete_logging_configuration(identifier=arn)
    _delete_config_and_wait(ivschat, arn)

    calls = {
        "CreateLoggingConfiguration": (created, False),
        # Unlike GetRoom, ivschat files GetLoggingConfiguration as a write event.
        "GetLoggingConfiguration": (read, False),
        "ListLoggingConfigurations": (listed, True),
        "UpdateLoggingConfiguration": (renamed, False),
        "DeleteLoggingConfiguration": (deleted, False),
    }
    ids = {op: resp["ResponseMetadata"]["RequestId"] for op, (resp, _) in calls.items()}
    recs = _poll_records(ct, since, set(ids.values()))
    for op, (_, read_only) in calls.items():
        rec = recs[ids[op]]
        assert rec["eventName"] == op, f"{op} audited as {rec['eventName']!r}"
        assert rec["eventSource"] == _SOURCE, f"{op} eventSource: {rec['eventSource']!r}"
        assert rec["readOnly"] is read_only, f"{op} readOnly: {rec['readOnly']!r}, want {read_only}"
        assert rec.get("errorCode") is None, f"{op} audited an error: {rec.get('errorCode')!r}"
        assert rec["recipientAccountId"] == ctx.account, f"{op} was filed in another account"

    create_params = recs[ids["CreateLoggingConfiguration"]]["requestParameters"]
    assert create_params["name"] == first_name, f"create name audited as {create_params['name']!r}"
    assert create_params["destinationConfiguration"] == {"s3": {"bucketName": bucket}}, (
        f"create destination audited as {create_params['destinationConfiguration']!r}"
    )
    create_out = recs[ids["CreateLoggingConfiguration"]]["responseElements"]
    assert create_out["arn"] == arn, "create responseElements name another configuration"
    for op in ("GetLoggingConfiguration", "UpdateLoggingConfiguration", "DeleteLoggingConfiguration"):
        assert recs[ids[op]]["requestParameters"]["identifier"] == arn, f"{op} names another config"
    read_out = recs[ids["GetLoggingConfiguration"]]["responseElements"]
    assert read_out["state"] == "ACTIVE", f"get audited state {read_out.get('state')!r}"
    update_params = recs[ids["UpdateLoggingConfiguration"]]["requestParameters"]
    assert update_params["name"] == second_name, f"update name audited as {update_params['name']!r}"
    list_params = recs[ids["ListLoggingConfigurations"]]["requestParameters"]
    assert list_params["maxResults"] == 50, f"list audited as {list_params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
