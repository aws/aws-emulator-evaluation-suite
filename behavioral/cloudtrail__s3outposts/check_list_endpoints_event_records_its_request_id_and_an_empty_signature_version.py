"""list-endpoints-event-records-its-request-id-and-an-empty-signature-version."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags

CHECK = 'list-endpoints-event-records-its-request-id-and-an-empty-signature-version'
GROUP = 'audit'
SERVICES = ['cloudtrail', 's3outposts']

_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _audited(ctx, trail, event_name: str, request_id: str) -> dict:
    """The management event CloudTrail serves for ``request_id``; raises when none arrives."""
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 45.0)
    pause = 2.0
    while True:
        token = None
        while True:
            kw = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
                  "StartTime": since}
            if token:
                kw["NextToken"] = token
            page = trail.lookup_events(**kw)
            for event in page["Events"]:
                body = json.loads(event["CloudTrailEvent"])
                if body.get("requestID") == request_id:
                    return body
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() > deadline:
            raise AssertionError(f"no {event_name} event carrying the call's request id was served")
        # CloudTrail serves management events minutes after the call; back off between reads.
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:happy-path", "cap:c1", "plane:control")
def run(ctx) -> None:
    """A SigV4-signed ListEndpoints becomes a read-only management event under its own request id,
    whose additionalEventData names a SignatureVersion key holding an empty string.
    """
    outposts = ctx.client("s3outposts")
    trail = ctx.client("cloudtrail")

    listed = outposts.list_endpoints()
    assert isinstance(listed["Endpoints"], list), f"ListEndpoints returned {listed!r}"
    request_id = listed["ResponseMetadata"]["RequestId"]
    assert isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id), (
        f"ListEndpoints answered with request id {request_id!r}, expected a lowercase UUID"
    )

    event = _audited(ctx, trail, "ListEndpoints", request_id)
    assert event["eventSource"] == "s3-outposts.amazonaws.com", (
        f"eventSource was {event['eventSource']!r}, expected 's3-outposts.amazonaws.com'"
    )
    assert event["eventName"] == "ListEndpoints", f"eventName was {event['eventName']!r}"
    assert event["requestID"] == request_id, f"requestID was {event['requestID']!r}"
    assert event["awsRegion"] == ctx.region, f"awsRegion was {event['awsRegion']!r}"
    assert event["recipientAccountId"] == ctx.account, "recipientAccountId is not the caller's account"
    assert event["readOnly"] is True, f"readOnly was {event['readOnly']!r}, expected True"
    assert event["eventCategory"] == "Management", f"eventCategory was {event['eventCategory']!r}"
    assert event["eventType"] == "AwsApiCall", f"eventType was {event['eventType']!r}"
    assert "errorCode" not in event, f"a served call was audited with errorCode {event.get('errorCode')!r}"
    extra = event["additionalEventData"]
    assert extra["SignatureVersion"] == "", (
        f"additionalEventData.SignatureVersion was {extra['SignatureVersion']!r}, expected ''"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
