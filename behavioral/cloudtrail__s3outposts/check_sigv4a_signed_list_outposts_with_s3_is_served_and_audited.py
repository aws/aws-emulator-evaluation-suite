"""sigv4a-signed-list-outposts-with-s3-is-served-and-audited."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.config import Config

from behavioral_harness import tags

CHECK = 'sigv4a-signed-list-outposts-with-s3-is-served-and-audited'
GROUP = 'audit'
SERVICES = ['cloudtrail', 's3outposts']

_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _event_for(ctx, trail, name: str, request_id: str) -> dict:
    """Page LookupEvents for ``name`` until the record of ``request_id`` shows up."""
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 45.0)
    wait = 2.0
    while True:
        pages = trail.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
            StartTime=since,
        )
        for page in pages:
            for item in page["Events"]:
                record = json.loads(item["CloudTrailEvent"])
                if record.get("requestID") == request_id:
                    return record
        if time.monotonic() > deadline:
            raise AssertionError(f"CloudTrail served no {name} record for the signed request")
        # Delivery to LookupEvents lags the call by minutes; widen the gap between reads.
        time.sleep(wait)
        wait = min(wait * 2, 20.0)


@tags("axis:happy-path", "cap:c1", "plane:control")
def run(ctx) -> None:
    """S3 on Outposts serves a SigV4A-signed (ECDSA P-256) request, and CloudTrail records it as a
    read-only management event whose additionalEventData.SignatureVersion is an empty string.
    """
    trail = ctx.client("cloudtrail")
    asym = ctx.client("s3outposts", config=Config(signature_version="v4a"))
    sent = []
    asym.meta.events.register(
        "before-send.s3outposts.ListOutpostsWithS3", lambda request, **_: sent.append(dict(request.headers))
    )

    answer = asym.list_outposts_with_s3()
    assert len(sent) == 1, f"{len(sent)} request(s) were sent, expected one"
    auth = sent[0]["Authorization"]
    auth = auth.decode() if isinstance(auth, bytes) else auth
    assert auth.startswith("AWS4-ECDSA-P256-SHA256 "), f"the request was signed with {auth.split(' ')[0]!r}"
    region_set = sent[0]["X-Amz-Region-Set"]
    region_set = region_set.decode() if isinstance(region_set, bytes) else region_set
    regions = region_set.split(",")
    assert "*" in regions or ctx.region in regions, f"X-Amz-Region-Set was {region_set!r}"
    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the SigV4A request answered HTTP {answer['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert isinstance(answer["Outposts"], list), f"ListOutpostsWithS3 returned {answer!r}"

    request_id = answer["ResponseMetadata"]["RequestId"]
    assert isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id), (
        f"the SigV4A request was answered with request id {request_id!r}, expected a lowercase UUID"
    )
    record = _event_for(ctx, trail, "ListOutpostsWithS3", request_id)
    assert record["eventSource"] == "s3-outposts.amazonaws.com", (
        f"eventSource was {record['eventSource']!r}"
    )
    assert record["readOnly"] is True, f"readOnly was {record['readOnly']!r}, expected True"
    assert record["managementEvent"] is True, f"managementEvent was {record['managementEvent']!r}"
    assert record["awsRegion"] == ctx.region, f"awsRegion was {record['awsRegion']!r}"
    assert "errorCode" not in record, f"the served request was audited as {record.get('errorCode')!r}"
    sig = record["additionalEventData"]["SignatureVersion"]
    assert sig == "", f"additionalEventData.SignatureVersion was {sig!r}, expected ''"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
