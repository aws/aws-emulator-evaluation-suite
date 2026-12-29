"""duplicate-create-application-rejected-and-both-calls-reach-event-history."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-create-application-rejected-and-both-calls-reach-event-history"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "serverlessrepo"]

# Event history receives a management event about 5 minutes after the call on average; the
# bound leaves room for a slow delivery.
_TRAIL_BUDGET_S = 1200.0

_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Description: A single queue, published to record its audit events.
Resources:
  Inbox:
    Type: AWS::SQS::Queue
"""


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


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the duplicate CreateApplication was accepted: {sorted(got)!r}")


def _create_events(ct, since, app_name: str, others: set | None = None) -> list[dict]:
    """Every CreateApplication record since ``since`` whose request names ``app_name``;
    the requestParameters keys of the other records go into ``others``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateApplication"}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            body = json.loads(ev["CloudTrailEvent"])
            if body.get("eventSource") != "serverlessrepo.amazonaws.com":
                continue
            params = body.get("requestParameters") or {}
            if params.get("name") == app_name:
                found.append(body)
            elif others is not None:
                others.add(tuple(sorted(params)))
    return found


def _await_both(ctx, ct, since, app_name: str) -> tuple[dict, dict]:
    """Poll event history until it holds the accepted and the refused call; raise on timeout."""
    left = ctx.time_left()
    cap = _TRAIL_BUDGET_S if left is None else max(30.0, min(_TRAIL_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    others: set = set()
    while True:
        seen = _create_events(ct, since, app_name, others)
        accepted = [b for b in seen if "errorCode" not in b]
        refused = [b for b in seen if "errorCode" in b]
        if accepted and refused:
            return accepted[0], refused[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {cap:.0f}s event history held {len(accepted)} accepted and "
                f"{len(refused)} refused CreateApplication record(s) naming the application; "
                f"expected one of each; other records carried requestParameters keys "
                f"{sorted(others)!r}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:eventing",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A second CreateApplication under a taken name is refused with ConflictException and leaves
    the first application as it was; CloudTrail event history records both calls as write events
    naming the application, the refused one carrying that errorCode.

    Reference: https://docs.aws.amazon.com/serverlessrepo/latest/devguide/logging-using-cloudtrail.html
    """
    sar = ctx.client("serverlessrepo")
    ct = ctx.client("cloudtrail")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    app_name = ctx.unique_name("sim2real-xsvc-sartrail-")
    app_id = sar.create_application(
        Name=app_name,
        Author="sim2real-audit",
        Description="audit trail of an application create",
        SemanticVersion="1.0.0",
        TemplateBody=_TEMPLATE,
    )["ApplicationId"]
    ctx.on_cleanup(
        _teardown(lambda a=app_id: sar.delete_application(ApplicationId=a), "NotFoundException")
    )
    assert app_id.endswith(f":applications/{app_name}"), (
        f"the application id {app_id!r} does not end with the requested name"
    )

    code, message, status = _refusal(lambda: sar.create_application(
        Name=app_name,
        Author="sim2real-audit",
        Description="second application under a taken name",
        SemanticVersion="1.0.0",
        TemplateBody=_TEMPLATE,
    ))
    assert (code, status) == ("ConflictException", 409), (
        f"a second application under the same name returned {code!r} ({status!r}), expected "
        f"ConflictException (409)"
    )
    assert message == f"Application with id {app_id} already exists.", (
        f"the duplicate-name refusal said {message!r}"
    )

    accepted, refused = _await_both(ctx, ct, since, app_name)

    for label, body in (("accepted", accepted), ("refused", refused)):
        assert body.get("readOnly") is False, (
            f"the {label} CreateApplication record has readOnly {body.get('readOnly')!r}, "
            f"expected False for a write"
        )
        assert body.get("awsRegion") == ctx.region, (
            f"the {label} record was logged in {body.get('awsRegion')!r}, expected {ctx.region!r}"
        )
        assert body.get("recipientAccountId") == ctx.account, (
            f"the {label} record names a recipient account of shape "
            f"{len(str(body.get('recipientAccountId')))} characters, not the caller's account"
        )
        assert body.get("eventType") == "AwsApiCall", (
            f"the {label} record has eventType {body.get('eventType')!r}, expected 'AwsApiCall'"
        )

    request = accepted.get("requestParameters") or {}
    assert request.get("semanticVersion") == "1.0.0", (
        f"the accepted record's requestParameters carry semanticVersion "
        f"{request.get('semanticVersion')!r}, expected '1.0.0'"
    )
    response = accepted.get("responseElements") or {}
    assert response.get("applicationId") == app_id, (
        f"the accepted record's responseElements carry applicationId keys {sorted(response)!r}; "
        f"expected the created application's id"
    )

    assert refused.get("errorCode") == "ConflictException", (
        f"the refused record carries errorCode {refused.get('errorCode')!r}, expected "
        f"'ConflictException'"
    )
    refused_out = refused.get("responseElements") or {}
    assert "applicationId" not in refused_out, (
        f"the refused record carries responseElements keys {sorted(refused_out)!r}; a refused "
        f"call created no application"
    )

    # Only the first application exists under the name.
    got = sar.get_application(ApplicationId=app_id)
    assert (got["Name"], got["Description"]) == (app_name, "audit trail of an application create"), (
        f"the application under the name reads back as {got['Name']!r} / {got['Description']!r}; "
        f"the refused call must not have replaced it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
