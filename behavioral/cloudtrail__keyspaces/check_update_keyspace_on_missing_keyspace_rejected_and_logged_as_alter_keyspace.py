"""update-keyspace-on-missing-keyspace-rejected-and-logged-as-alter-keyspace."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-keyspace-on-missing-keyspace-rejected-and-logged-as-alter-keyspace"
GROUP = "eventing"
SERVICES = ["cloudtrail", "keyspaces"]

# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 1200.0
_GONE_BUDGET_S = 240.0
_SOURCE = "cassandra.amazonaws.com"
_THROTTLED = ("ThrottlingException", "Throttling")
_REQUEST_ID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def _name(ctx, prefix: str) -> str:
    """A keyspace name: letters, digits and underscores only, at most 48 characters."""
    return ctx.unique_name(prefix + "-").replace("-", "_")[:48]


def _refusal(fn) -> tuple[str, str, str]:
    """``(code, message, request id)`` of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response.get("ResponseMetadata", {}).get("RequestId", ""),
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_keyspace(ks, keyspace: str) -> dict:
    """GetKeyspace once the new keyspace is readable; creation completes asynchronously."""
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            return ks.get_keyspace(keyspaceName=keyspace)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace not readable {_GONE_BUDGET_S:.0f}s after its create")
        time.sleep(2.0)


def _drop_keyspace(ks, keyspace: str) -> None:
    """Delete the keyspace, then wait until reads say it is gone."""
    try:
        ks.delete_keyspace(keyspaceName=keyspace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            ks.get_keyspace(keyspaceName=keyspace)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace still readable {_GONE_BUDGET_S:.0f}s after its delete")
        time.sleep(2.0)


def _history(ct, since: datetime.datetime) -> dict[str, dict]:
    """Keyspaces management events in event history since ``since``, keyed by request id."""
    found: dict[str, dict] = {}
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID"):
                    found[record["requestID"]] = record
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _THROTTLED:
            raise
    return found


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """UpdateKeyspace naming a keyspace that does not exist is refused ResourceNotFoundException,
    and event history logs the refused call as AlterKeyspace with errorCode CONFIG_ERROR.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    ks, ct = ctx.client("keyspaces"), ctx.client("cloudtrail")
    keyspace = _name(ctx, "sim2real_xsvc_ctup")
    missing = keyspace[:40] + "_absent"
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    # Positive control: a keyspace this run owns is created, readable and logged without error.
    created = ks.create_keyspace(
        keyspaceName=keyspace, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda: _drop_keyspace(ks, keyspace))
    created_id = created["ResponseMetadata"]["RequestId"]
    assert _REQUEST_ID.fullmatch(created_id), (
        f"CreateKeyspace answered a request id of length {len(created_id)} that is not a UUID"
    )
    got = _wait_keyspace(ks, keyspace)
    assert got["keyspaceName"] == keyspace, f"GetKeyspace returned {got['keyspaceName']!r}"

    # The second Region is arbitrary filler that a MULTI_REGION request requires; the request
    # names a keyspace that does not exist, so it is refused before any replication applies.
    second = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    code, message, refused_id = _refusal(
        lambda: ks.update_keyspace(
            keyspaceName=missing,
            replicationSpecification={
                "replicationStrategy": "MULTI_REGION",
                "regionList": [ctx.region, second],
            },
            clientSideTimestamps={"status": "ENABLED"},
        )
    )
    assert (code, message) == (
        "ResourceNotFoundException", f"Keyspace {missing} does not exist"
    ), f"UpdateKeyspace on a missing keyspace answered {(code, message)!r}"
    assert _REQUEST_ID.fullmatch(refused_id), (
        f"the refusal carried a request id of length {len(refused_id)} that is not a UUID"
    )
    absent = _refusal(lambda: ks.get_keyspace(keyspaceName=missing))
    assert absent[:2] == ("ResourceNotFoundException", f"Keyspace {missing} does not exist"), (
        f"the refused update left something readable: {absent[:2]!r}"
    )

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget_s = max(60.0, min(_DELIVERY_BUDGET_S, left - 300.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    events = _history(ct, since)
    while not {created_id, refused_id} <= set(events):
        assert time.monotonic() < deadline, (
            f"after {budget_s:.0f}s event history held the create: {created_id in events}, "
            f"the refused update: {refused_id in events}"
        )
        # poll-interval: event history delivery takes minutes; backing off keeps LookupEvents
        # (2 requests per second per account) well under its rate.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        events = _history(ct, since)

    control = events[created_id]
    assert control["eventName"] == "CreateKeyspace", f"create logged as {control['eventName']!r}"
    assert control.get("errorCode") is None, f"the create logged {control.get('errorCode')!r}"

    refused = events[refused_id]
    assert refused["eventName"] == "AlterKeyspace", (
        f"UpdateKeyspace was logged as {refused['eventName']!r}, expected 'AlterKeyspace'"
    )
    assert refused["eventSource"] == _SOURCE, f"source {refused['eventSource']!r}"
    assert refused["readOnly"] is False, "the refused AlterKeyspace was logged as read-only"
    assert refused.get("managementEvent") is True, (
        f"the refused AlterKeyspace managementEvent was {refused.get('managementEvent')!r}"
    )
    assert refused.get("recipientAccountId") == ctx.account, (
        "the refused AlterKeyspace was logged for another account"
    )
    # The event carries the Cassandra protocol's error class, not the API's error code.
    assert refused.get("errorCode") == "CONFIG_ERROR", (
        f"the refused update logged errorCode {refused.get('errorCode')!r}, expected 'CONFIG_ERROR'"
    )
    params = refused.get("requestParameters") or {}
    assert params.get("keyspaceName") == missing, (
        f"the refused update named keyspace {params.get('keyspaceName')!r}, expected {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
