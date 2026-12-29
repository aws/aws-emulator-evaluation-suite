"""refused-get-environment-recorded-with-error-code-beside-admitted-one."""
from __future__ import annotations

import datetime
import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "refused-get-environment-recorded-with-error-code-beside-admitted-one"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "interconnect"]

# Event history receives a management event within about 15 minutes of the call.
_HISTORY_BUDGET_S = 1200.0


def _refused(call) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``call`` raises; a success raises too."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call answered {out!r}")


def _records(ct, request_ids: set[str], since) -> dict[str, dict]:
    """GetEnvironment records since ``since`` whose requestID is one of ``request_ids``."""
    found: dict[str, dict] = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GetEnvironment"}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            body = json.loads(ev["CloudTrailEvent"])
            if body.get("requestID") in request_ids:
                found[body["requestID"]] = body
    return found


def _await_records(ctx, ct, request_ids: set[str], since) -> dict[str, dict]:
    """Poll event history, backing off, until every request id has its record."""
    left = ctx.time_left()
    cap = _HISTORY_BUDGET_S if left is None else max(30.0, min(_HISTORY_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        found = _records(ct, request_ids, since)
        if set(found) == request_ids:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(request_ids - set(found))} of {len(request_ids)} GetEnvironment call(s) "
                f"had no event history record after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _shown(body: dict) -> dict:
    """The record without the caller's identity and address, for a failure message."""
    return {k: v for k, v in body.items()
            if k not in ("userIdentity", "sourceIPAddress", "recipientAccountId")}


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GetEnvironment refused for an unknown id reaches CloudTrail as a read-only
    interconnect.amazonaws.com event carrying an error; the admitted call's record carries none.

    Reference: https://docs.aws.amazon.com/interconnect/latest/userguide/logging-using-cloudtrail.html
    """
    ic = ctx.client("interconnect")
    ct = ctx.client("cloudtrail")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    pages = ic.get_paginator("list_environments").paginate()
    env_ids = sorted(e["environmentId"] for page in pages for e in page["environments"])
    assert env_ids, "the Region should offer at least one Interconnect environment"
    env_id = env_ids[0]
    assert isinstance(env_id, str) and 1 <= len(env_id) <= 64, (
        f"an environment id should be a 1-64 character string; got {env_id!r}")
    unknown = ctx.unique_name("sim2real-noenv-")[:64]

    admitted = ic.get_environment(id=env_id)
    assert admitted["environment"]["environmentId"] == env_id, (
        f"GetEnvironment should describe {env_id!r}; got {admitted['environment']!r}")
    admitted_id = admitted["ResponseMetadata"]["RequestId"]
    assert isinstance(admitted_id, str) and admitted_id, (
        f"the admitted call should carry a request id; got {admitted_id!r}")

    code, message, refused_id = _refused(lambda: ic.get_environment(id=unknown))
    assert (code, message) == (
        "InterconnectClientException",
        f"Unable to process request: This environment model with id {unknown} could not be found",
    ), f"an unknown environment id should be refused by the lookup; got {(code, message)!r}"
    assert isinstance(refused_id, str) and refused_id and refused_id != admitted_id, (
        f"the refused call should carry its own request id; got {refused_id!r} "
        f"beside {admitted_id!r}")

    found = _await_records(ctx, ct, {admitted_id, refused_id}, since)
    scope = [{"accountId": ctx.account, "type": "AWS::Interconnect::Environment",
              "ARN": f"arn:aws:interconnect:{ctx.region}:{ctx.account}:environment/*"}]
    for rid, sent in ((admitted_id, env_id), (refused_id, unknown)):
        body = found[rid]
        seen = (body.get("eventSource"), body.get("eventName"), body.get("readOnly"),
                body.get("awsRegion"), body.get("requestParameters"), body.get("resources"))
        assert seen == ("interconnect.amazonaws.com", "GetEnvironment", True, ctx.region,
                        {"id": sent}, scope), (
            f"the record should name the service, the call, the id sent and the environment "
            f"scope; got {_shown(body)!r}")

    refused_body = found[refused_id]
    # The trail records a generic error, not the exception the API returned to the caller.
    outcome = (refused_body.get("errorCode"), refused_body.get("errorMessage"))
    assert outcome == ("UnknownError", "An unknown error occurred"), (
        f"the refused call's record should carry an error; got {_shown(refused_body)!r}")
    admitted_body = found[admitted_id]
    assert "errorCode" not in admitted_body and "errorMessage" not in admitted_body, (
        f"the admitted call's record should carry no error; got {_shown(admitted_body)!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
