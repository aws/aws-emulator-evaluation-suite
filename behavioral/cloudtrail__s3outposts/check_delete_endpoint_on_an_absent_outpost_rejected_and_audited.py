"""delete-endpoint-on-an-absent-outpost-rejected-and-audited."""
from __future__ import annotations

import datetime
import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-endpoint-on-an-absent-outpost-rejected-and-audited'
GROUP = 'audit'
SERVICES = ['cloudtrail', 's3outposts']

_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ABSENT = "The specified outpost does not exist, or does not have S3 capacity provisioned on it."


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success fails the check, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _trail_record(ctx, trail, request_id: str) -> dict:
    """The DeleteEndpoint record CloudTrail serves for ``request_id``."""
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 45.0)
    delay = 2.0
    while True:
        marker = None
        while True:
            args = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "DeleteEndpoint"}],
                    "StartTime": since}
            if marker:
                args["NextToken"] = marker
            resp = trail.lookup_events(**args)
            for entry in resp["Events"]:
                doc = json.loads(entry["CloudTrailEvent"])
                if doc.get("requestID") == request_id:
                    return doc
            marker = resp.get("NextToken")
            if not marker:
                break
        if time.monotonic() > deadline:
            raise AssertionError("CloudTrail served no DeleteEndpoint record for the refused call")
        # Management events reach LookupEvents minutes after the call.
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteEndpoint naming an Outpost the account does not have is refused with
    ResourceNotFoundException, and CloudTrail audits the refusal with the same code and message.
    """
    outposts = ctx.client("s3outposts")
    trail = ctx.client("cloudtrail")
    outpost_id = "op-" + "".join(secrets.choice("0123456789abcdef") for _ in range(17))
    endpoint_id = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(19))

    # The legal neighbour: the same service and caller serve a read.
    served = outposts.list_endpoints()
    assert served["ResponseMetadata"]["HTTPStatusCode"] == 200, f"ListEndpoints answered {served!r}"
    assert isinstance(served["Endpoints"], list), f"ListEndpoints returned {served['Endpoints']!r}"
    ids = [e["EndpointArn"] for e in served["Endpoints"]]
    assert all(outpost_id not in arn for arn in ids), "the generated Outpost id is listed"

    exc = _refused(lambda: outposts.delete_endpoint(EndpointId=endpoint_id, OutpostId=outpost_id))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ResourceNotFoundException", _ABSENT), f"DeleteEndpoint was refused with {got!r}"
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 404, f"the refusal answered HTTP {status!r}, expected 404"

    request_id = exc.response["ResponseMetadata"]["RequestId"]
    assert isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id), (
        f"the refusal carried request id {request_id!r}, expected a lowercase UUID"
    )
    record = _trail_record(ctx, trail, request_id)
    assert record["eventSource"] == "s3-outposts.amazonaws.com", f"eventSource was {record['eventSource']!r}"
    assert (record["errorCode"], record["errorMessage"]) == got, (
        f"the trail recorded {(record['errorCode'], record['errorMessage'])!r}, expected {got!r}"
    )
    assert record["readOnly"] is False, f"readOnly was {record['readOnly']!r}, expected False"
    params = record["requestParameters"]
    assert params == {"OutpostId": outpost_id, "EndpointId": endpoint_id}, (
        f"requestParameters were {params!r}, expected the two ids the request sent"
    )
    assert record["responseElements"] is None, f"responseElements were {record['responseElements']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
