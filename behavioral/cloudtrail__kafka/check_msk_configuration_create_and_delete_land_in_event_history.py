"""msk-configuration-create-and-delete-land-in-event-history."""
from __future__ import annotations

import datetime
import json
import time
from urllib.parse import quote, unquote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-configuration-create-and-delete-land-in-event-history"
GROUP = "management-events"
SERVICES = ["cloudtrail", "kafka"]

# Event history indexes a management event a few minutes after the call; this bounds that wait.
_HISTORY_BUDGET_S = 900.0
# LookupEvents allows two requests per second per account; a backed-off poll keeps calls few.
_HISTORY_POLL_CAP_S = 15.0
_PROPERTIES = b"auto.create.topics.enable=false\nlog.retention.hours=24\n"

_GONE = {
    ("BadRequestException", "Configuration ARN does not exist."),
}


def _drop_configuration(kafka, arn: str) -> None:
    """Delete configuration ``arn`` unless a read shows it already gone or deleting."""
    try:
        state = kafka.describe_configuration(Arn=arn)["State"]
    except ClientError as exc:
        # A deleted configuration reads as a BadRequestException naming the missing ARN.
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) in _GONE:
            return
        raise
    if state != "DELETING":
        kafka.delete_configuration(Arn=arn)


def _events_for(ct, event_name: str, since: datetime.datetime, needle: str) -> list[dict]:
    """Parsed CloudTrail records of ``event_name`` since ``since`` whose text holds ``needle``."""
    found = []
    kwargs = {
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
        "StartTime": since,
        "MaxResults": 50,
    }
    for _ in range(5):
        page = ct.lookup_events(**kwargs)
        for ev in page["Events"]:
            if needle in ev.get("CloudTrailEvent", ""):
                found.append(json.loads(ev["CloudTrailEvent"]))
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    return found


@tags("axis:happy-path", "cap:c1", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting an MSK configuration takes it out of service at once (it reads DELETING or missing),
    and its create and delete each record a write management event from kafka.amazonaws.com
    that names the configuration, with no error, in CloudTrail event history.
    """
    kafka = ctx.client("kafka")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-behav-msktrail-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    created = kafka.create_configuration(
        Name=name,
        Description="sim2real configuration audited in event history",
        KafkaVersions=["3.6.0"],
        ServerProperties=_PROPERTIES,
    )
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _drop_configuration(kafka, a))
    assert created["Name"] == name, f"CreateConfiguration answered name {created['Name']!r}"
    assert arn.startswith(f"arn:aws:kafka:{ctx.region}:{ctx.account}:configuration/{name}/"), (
        f"configuration ARN has an unexpected form ({len(arn)} chars, name {name!r})"
    )

    kafka.delete_configuration(Arn=arn)
    try:
        state = kafka.describe_configuration(Arn=arn)["State"]
    except ClientError as exc:
        # A configuration whose deletion already finished reads as missing.
        err = exc.response["Error"]
        refusal = (err["Code"], err.get("Message"))
        assert refusal == ("BadRequestException", "Configuration ARN does not exist."), (
            f"DescribeConfiguration after DeleteConfiguration was refused with {refusal!r}"
        )
    else:
        assert state == "DELETING", (
            f"DescribeConfiguration after DeleteConfiguration answered state {state!r}"
        )

    create_events: list[dict] = []
    delete_events: list[dict] = []
    polls = 0
    delay = 1.0
    deadline = time.monotonic() + min(_HISTORY_BUDGET_S, (ctx.time_left() or 900.0) - 60)
    while True:
        polls += 1
        if not create_events:
            create_events = _events_for(ct, "CreateConfiguration", since, name)
        if not delete_events:
            delete_events = _events_for(ct, "DeleteConfiguration", since, name)
        if (create_events and delete_events) or time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, _HISTORY_POLL_CAP_S)

    assert len(create_events) == 1, (
        f"event history held {len(create_events)} CreateConfiguration records naming {name!r} "
        f"after {polls} reads, expected exactly 1"
    )
    assert len(delete_events) == 1, (
        f"event history held {len(delete_events)} DeleteConfiguration records naming the "
        f"configuration after {polls} reads, expected exactly 1"
    )

    for label, record in (("CreateConfiguration", create_events[0]),
                          ("DeleteConfiguration", delete_events[0])):
        summary = {
            k: record.get(k)
            for k in ("eventSource", "eventName", "readOnly", "eventType",
                      "managementEvent", "errorCode", "awsRegion")
        }
        assert summary == {
            "eventSource": "kafka.amazonaws.com",
            "eventName": label,
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "errorCode": None,
            "awsRegion": ctx.region,
        }, f"{label} record fields were {summary!r}"
        assert record.get("recipientAccountId") == ctx.account, (
            f"{label} record was delivered to an account of shape "
            f"{len(str(record.get('recipientAccountId')))} chars, not the caller's"
        )

    create_params = create_events[0].get("requestParameters") or {}
    assert create_params.get("name") == name, (
        f"CreateConfiguration requestParameters carried keys {sorted(create_params)!r}, "
        f"name {create_params.get('name')!r}"
    )
    create_out = create_events[0].get("responseElements") or {}
    assert create_out.get("arn") == arn, (
        f"CreateConfiguration responseElements carried keys {sorted(create_out)!r}; "
        f"its arn matches the created one: {create_out.get('arn') == arn}"
    )
    delete_params = delete_events[0].get("requestParameters") or {}
    # The ARN is a path label of DeleteConfiguration, so the record holds it percent-encoded.
    recorded = str(delete_params.get("arn"))
    assert recorded == quote(arn, safe=""), (
        f"DeleteConfiguration requestParameters.arn ({len(recorded)} chars) is not the deleted "
        f"ARN percent-encoded; decoded it matches: {unquote(recorded) == arn}, "
        f"slashes kept: {recorded.count('/')}, colons kept: {recorded.count(':')}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
