"""msk-duplicate-configuration-name-refused-and-recorded-with-its-error."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-duplicate-configuration-name-refused-and-recorded-with-its-error"
GROUP = "management-events"
SERVICES = ["cloudtrail", "kafka"]

# Event history indexes a management event a few minutes after the call; this bounds that wait.
_HISTORY_BUDGET_S = 900.0
# LookupEvents allows two requests per second per account; a backed-off poll keeps calls few.
_HISTORY_POLL_CAP_S = 15.0
# A list read is polled at most this long for a configuration just created.
_LISTING_BUDGET_S = 60.0
_PROPERTIES = b"num.partitions=2\n"
_DUPLICATE_MESSAGE = "A resource with this name already exists."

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


def _refusal(fn) -> tuple[str, str]:
    """The error code and message ``fn`` raises; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create(kafka, name: str, description: str) -> dict:
    return kafka.create_configuration(
        Name=name, Description=description, KafkaVersions=["3.6.0"], ServerProperties=_PROPERTIES
    )


def _named(kafka, name: str) -> list[dict]:
    """Every configuration ListConfigurations returns under ``name``."""
    out = []
    for page in kafka.get_paginator("list_configurations").paginate():
        out.extend(c for c in page["Configurations"] if c["Name"] == name)
    return out


def _records(ct, since: datetime.datetime, needle: str) -> list[dict]:
    """Parsed CreateConfiguration records since ``since`` whose text holds ``needle``."""
    found = []
    kwargs = {
        "LookupAttributes": [
            {"AttributeKey": "EventName", "AttributeValue": "CreateConfiguration"}
        ],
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


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A second MSK configuration under a taken name is refused with ConflictException, leaves the
    first one unchanged, and event history records the refused call with that error code.
    """
    kafka = ctx.client("kafka")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-behav-mskdup-")
    neighbour = ctx.unique_name("sim2real-behav-mskdupn-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    first = _create(kafka, name, "sim2real first holder of the name")
    first_arn = first["Arn"]
    ctx.on_cleanup(lambda a=first_arn: _drop_configuration(kafka, a))

    code, message = _refusal(lambda: _create(kafka, name, "sim2real second claim on the name"))
    assert (code, message) == ("ConflictException", _DUPLICATE_MESSAGE), (
        f"a second configuration named {name!r} was refused with {code!r}: {message!r}"
    )

    # ListConfigurations may show a new configuration late, so the read is polled to a deadline.
    listing_deadline = time.monotonic() + min(_LISTING_BUDGET_S, (ctx.time_left() or 900.0) - 60)
    holders = _named(kafka, name)
    while first_arn not in [h["Arn"] for h in holders] and time.monotonic() < listing_deadline:
        time.sleep(2)
        holders = _named(kafka, name)
    assert [h["Arn"] for h in holders] == [first_arn], (
        f"ListConfigurations shows {len(holders)} configurations named {name!r}; expected only "
        f"the first one"
    )
    kept = kafka.describe_configuration(Arn=first_arn)
    assert (kept["Description"], kept["LatestRevision"]["Revision"], kept["State"]) == (
        "sim2real first holder of the name", 1, "ACTIVE"
    ), (
        f"the first configuration reads description {kept['Description']!r}, revision "
        f"{kept['LatestRevision']['Revision']!r}, state {kept['State']!r} after the refusal"
    )

    # The identical request under a free name is accepted.
    second = _create(kafka, neighbour, "sim2real second claim on the name")
    second_arn = second["Arn"]
    ctx.on_cleanup(lambda a=second_arn: _drop_configuration(kafka, a))
    assert second["Name"] == neighbour and second_arn != first_arn, (
        f"the request under a free name answered name {second['Name']!r}, a distinct ARN: "
        f"{second_arn != first_arn}"
    )

    records: list[dict] = []
    polls = 0
    delay = 1.0
    deadline = time.monotonic() + min(_HISTORY_BUDGET_S, (ctx.time_left() or 900.0) - 60)
    while True:
        polls += 1
        records = [r for r in _records(ct, since, name)
                   if (r.get("requestParameters") or {}).get("name") == name]
        if len(records) >= 2 or time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, _HISTORY_POLL_CAP_S)

    outcomes = sorted(
        ((r.get("errorCode") or ""), (r.get("responseElements") or {}).get("arn") == first_arn)
        for r in records
    )
    assert outcomes == [("", True), ("ConflictException", False)], (
        f"event history held {len(records)} CreateConfiguration records for {name!r} after "
        f"{polls} reads, as (errorCode, names the first ARN) pairs: {outcomes!r}; expected one "
        f"accepted and one refused with ConflictException"
    )
    refused = next(r for r in records if r.get("errorCode"))
    fields = {k: refused.get(k) for k in ("eventSource", "readOnly")}
    assert fields == {"eventSource": "kafka.amazonaws.com", "readOnly": False}, (
        f"the refused record carried {fields!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
