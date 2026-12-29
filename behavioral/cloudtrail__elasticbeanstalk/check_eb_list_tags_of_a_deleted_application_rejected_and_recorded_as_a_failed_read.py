"""eb-list-tags-of-a-deleted-application-rejected-and-recorded-as-a-failed-read."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "eb-list-tags-of-a-deleted-application-rejected-and-recorded-as-a-failed-read"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "elasticbeanstalk"]

# Event history usually shows a management event within about five minutes; this caps the wait.
_TRAIL_CAP_S = 900.0


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` that ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until(ctx, probe, what: str, cap_s: float):
    """Call ``probe`` until it returns something truthy, backing off; raise when ``cap_s`` ends."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(30.0, min(cap_s, left - 45.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _tag_reads(ct, arn: str, since) -> list[dict]:
    """ListTagsForResource records since ``since`` whose request named ``arn``."""
    found: dict[str, dict] = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ListTagsForResource"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            body = json.loads(event["CloudTrailEvent"])
            if (body.get("requestParameters") or {}).get("resourceArn") == arn:
                found[body["eventID"]] = body  # one record per event id
    return list(found.values())


def _app_gone(eb, name: str) -> bool:
    return eb.describe_applications(ApplicationNames=[name])["Applications"] == []


def _delete_if_present(eb, name: str) -> None:
    """Delete the application unless the check already did; a failed delete raises."""
    if not _app_gone(eb, name):
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)


def _both_reads(ct, arn: str, since) -> list[dict]:
    """The ARN's ListTagsForResource records once at least two have arrived, else empty."""
    found = _tag_reads(ct, arn, since)
    return found if len(found) >= 2 else []


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource on a deleted application's ARN is refused ResourceNotFoundException, and
    CloudTrail records both the served read before the delete and the refused one after it.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.cloudtrail.html
    """
    eb = ctx.client("elasticbeanstalk")
    ct = ctx.client("cloudtrail")
    app = ctx.unique_name("sim2real-xsvc-ctgone-")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = eb.create_application(
        ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Application"]["ApplicationArn"]
    ctx.on_cleanup(lambda n=app: _delete_if_present(eb, n))
    shape = rf"arn:aws[\w-]*:elasticbeanstalk:{re.escape(ctx.region)}:{ctx.account}:application/{re.escape(app)}"
    assert re.fullmatch(shape, arn), f"CreateApplication returned an ARN of unexpected shape {arn!r}"

    live = eb.list_tags_for_resource(ResourceArn=arn)
    assert live["ResourceArn"] == arn, f"ListTagsForResource echoed another ARN: {live['ResourceArn']!r}"
    assert live["ResourceTags"] == [{"Key": "sim2real", "Value": CHECK}], (
        f"the live application listed tags {live['ResourceTags']!r}"
    )

    eb.delete_application(ApplicationName=app)
    _until(ctx, lambda: _app_gone(eb, app), "the deleted application dropping out of DescribeApplications", 120.0)

    got = _refused(lambda: eb.list_tags_for_resource(ResourceArn=arn))
    expected_msg = f"Resource not found for ARN '{arn}'."
    assert got == ("ResourceNotFoundException", expected_msg), (
        f"ListTagsForResource of the deleted application answered {got!r}"
    )

    records = _until(
        ctx,
        lambda: _both_reads(ct, arn, since),
        "two ListTagsForResource records naming the application ARN in event history",
        _TRAIL_CAP_S,
    )
    failed = [r for r in records if "errorCode" in r]
    served = [r for r in records if "errorCode" not in r]
    assert (len(served), len(failed)) == (1, 1), (
        f"expected one served and one refused record, got {len(served)} served and {len(failed)} refused"
    )
    bad = failed[0]
    assert bad.get("errorCode") == "ResourceNotFoundException", f"errorCode was {bad.get('errorCode')!r}"
    assert bad.get("errorMessage") == expected_msg, f"errorMessage was {bad.get('errorMessage')!r}"
    for rec in (served[0], bad):
        assert rec.get("eventSource") == "elasticbeanstalk.amazonaws.com", (
            f"eventSource was {rec.get('eventSource')!r}"
        )
        assert rec.get("readOnly") is True, f"readOnly was {rec.get('readOnly')!r}"
        assert rec.get("awsRegion") == ctx.region, f"awsRegion was {rec.get('awsRegion')!r}"
        assert rec.get("recipientAccountId") == ctx.account, "recipientAccountId is not the caller's account"
    assert bad.get("responseElements") is None, f"the refused read recorded a response: {bad.get('responseElements')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
