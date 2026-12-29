"""eb-read-calls-on-an-application-are-recorded-naming-it."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "eb-read-calls-on-an-application-are-recorded-naming-it"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "elasticbeanstalk"]

# Event history usually shows a management event within about five minutes; this caps the wait.
_HISTORY_WAIT_S = 900.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _records(ct, event_name: str, marker: str, since) -> list[dict]:
    """Every ``event_name`` record since ``since`` whose requestParameters mention ``marker``."""
    hits: dict[str, dict] = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            body = json.loads(event["CloudTrailEvent"])
            if marker in json.dumps(body.get("requestParameters") or {}):
                hits[body["eventID"]] = body  # one record per event id
    return list(hits.values())


def _wait_for_records(ctx, ct, event_name: str, marker: str, since) -> list[dict]:
    """Poll event history, backing off, until a matching record shows; raise when the wait ends."""
    left = ctx.time_left()
    cap = _HISTORY_WAIT_S if left is None else max(30.0, min(_HISTORY_WAIT_S, left - 45.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        hits = _records(ct, event_name, marker, since)
        if hits:
            return hits
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held no {event_name} record naming the application after {cap:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _summary(body: dict) -> str:
    """The record without caller identity or source address, cut for a failure message."""
    kept = {k: v for k, v in body.items() if k not in ("userIdentity", "sourceIPAddress")}
    return json.dumps(kept, default=str)[:260]


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeApplications and ListTagsForResource on an application are each recorded in CloudTrail
    as a read-only elasticbeanstalk.amazonaws.com event whose request names that application.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.cloudtrail.html
    """
    eb = ctx.client("elasticbeanstalk")
    ct = ctx.client("cloudtrail")
    app = ctx.unique_name("sim2real-xsvc-ctread-")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    created = eb.create_application(
        ApplicationName=app,
        Description="sim2real audit trail read",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Application"]
    ctx.on_cleanup(_teardown(
        lambda n=app: eb.delete_application(ApplicationName=n, TerminateEnvByForce=True)))
    arn = created["ApplicationArn"]
    arn_shape = (
        rf"arn:aws[\w-]*:elasticbeanstalk:{re.escape(ctx.region)}:{ctx.account}"
        rf":application/{re.escape(app)}"
    )
    assert re.fullmatch(arn_shape, arn), f"CreateApplication returned an ARN of unexpected shape {arn!r}"

    listed = eb.describe_applications(ApplicationNames=[app])["Applications"]
    assert [a["ApplicationName"] for a in listed] == [app], (
        f"DescribeApplications for the one name returned {[a['ApplicationName'] for a in listed]!r}"
    )
    tag_view = eb.list_tags_for_resource(ResourceArn=arn)
    assert {"Key": "sim2real", "Value": CHECK} in tag_view["ResourceTags"], (
        f"ListTagsForResource omitted the creation tag: {tag_view['ResourceTags']!r}"
    )

    for event_name, expected_params in (
        ("DescribeApplications", {"applicationNames": [app]}),
        ("ListTagsForResource", {"resourceArn": arn}),
    ):
        hits = _wait_for_records(ctx, ct, event_name, app, since)
        assert len(hits) == 1, f"expected one {event_name} record naming the application, got {len(hits)}"
        rec = hits[0]
        detail = _summary(rec)
        assert rec.get("eventSource") == "elasticbeanstalk.amazonaws.com", (
            f"{event_name} eventSource was {rec.get('eventSource')!r}"
        )
        assert rec.get("eventName") == event_name, f"eventName was {rec.get('eventName')!r}"
        assert rec.get("requestParameters") == expected_params, (
            f"{event_name} requestParameters were not {expected_params!r}: {detail}"
        )
        assert rec.get("readOnly") is True, f"{event_name} readOnly was {rec.get('readOnly')!r}: {detail}"
        assert "errorCode" not in rec, f"a served {event_name} carried an errorCode: {detail}"
        assert rec.get("awsRegion") == ctx.region, f"{event_name} awsRegion was {rec.get('awsRegion')!r}"
        assert rec.get("recipientAccountId") == ctx.account, (
            f"{event_name} recipientAccountId is not the caller's account"
        )
        assert rec.get("eventType") == "AwsApiCall", f"{event_name} eventType was {rec.get('eventType')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
