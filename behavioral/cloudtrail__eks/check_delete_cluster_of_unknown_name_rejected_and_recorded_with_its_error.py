"""delete-cluster-of-unknown-name-rejected-and-recorded-with-its-error."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-cluster-of-unknown-name-rejected-and-recorded-with-its-error"
GROUP = "observability"
SERVICES = ["cloudtrail", "eks"]

# The page size the accepted ListClusters sends, read back from its CloudTrail record.
_LIST_PAGE = 59


def _refusal(fn):
    """The (Code, Message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _events(trail, event_name: str, since, match):
    """CloudTrail events named ``event_name`` since ``since`` whose record satisfies ``match``."""
    found, token = [], None
    while True:
        kwargs = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
                  "StartTime": since}
        if token:
            kwargs["NextToken"] = token
        page = trail.lookup_events(**kwargs)
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if match(record):
                found.append(record)
        token = page.get("NextToken")
        if not token:
            return found


def _await_event(ctx, trail, event_name: str, since, match):
    """The first matching record, polled for within CloudTrail's delivery delay."""
    left = ctx.time_left()
    cap = 1080.0 if left is None else max(10.0, min(1080.0, left - 30.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        found = _events(trail, event_name, since, match)
        if found:
            return found[0]
        if time.monotonic() >= deadline:
            raise AssertionError(f"no {event_name} event reached the event history in {cap:.0f}s")
        time.sleep(pause)
        pause = min(30.0, pause * 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteCluster of a name never created is refused with ResourceNotFoundException; CloudTrail
    records it with that errorCode and the refusal's message in responseElements, a ListClusters with
    no errorCode.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html
    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_DeleteCluster.html
    """
    eks = ctx.client("eks")
    trail = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    name = ctx.unique_name("sim2real-xsvc-ekstrail-none-")
    missing = ("ResourceNotFoundException", f"No cluster found for name: {name}.")

    # Positive control: the same service accepts a request from this caller.
    page = eks.list_clusters(maxResults=_LIST_PAGE)
    assert name not in page["clusters"], f"{name!r} is listed before anything created it"

    got = _refusal(lambda: eks.delete_cluster(name=name))
    assert got == missing, f"DeleteCluster of an unknown name: expected {missing!r}, got {got!r}"
    got = _refusal(lambda: eks.describe_cluster(name=name))
    assert got == missing, f"DescribeCluster after the refused delete: expected {missing!r}, got {got!r}"

    record = _await_event(ctx, trail, "DeleteCluster", since,
                          lambda r: (r.get("requestParameters") or {}).get("name") == name)
    summary = {k: record.get(k) for k in
               ("eventSource", "eventName", "readOnly", "errorCode", "errorMessage",
                "awsRegion", "recipientAccountId")}
    want = {"eventSource": "eks.amazonaws.com", "eventName": "DeleteCluster", "readOnly": False,
            "errorCode": missing[0], "errorMessage": None, "awsRegion": ctx.region,
            "recipientAccountId": ctx.account}
    assert summary == want, f"refused DeleteCluster record: expected {want!r}, got {summary!r}"
    refused = {"clusterName": name, "message": missing[1]}
    assert record.get("responseElements") == refused, (
        f"refused DeleteCluster responseElements: expected {refused!r}, "
        f"got {record.get('responseElements')!r}"
    )

    # Only this run's request matches: CloudTrail records each call's own request id.
    list_id = page["ResponseMetadata"]["RequestId"]
    control = _await_event(ctx, trail, "ListClusters", since,
                           lambda r: r.get("requestID") == list_id)
    summary = {k: control.get(k) for k in ("eventName", "readOnly", "errorCode")}
    summary["maxResults"] = str((control.get("requestParameters") or {}).get("maxResults"))
    want = {"eventName": "ListClusters", "readOnly": True, "errorCode": None,
            "maxResults": str(_LIST_PAGE)}
    assert summary == want, f"accepted ListClusters record: expected {want!r}, got {summary!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
