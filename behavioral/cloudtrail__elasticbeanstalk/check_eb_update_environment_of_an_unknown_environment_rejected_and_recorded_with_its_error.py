"""eb-update-environment-of-an-unknown-environment-rejected-and-recorded-with-its-error."""
from __future__ import annotations

import datetime
import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "eb-update-environment-of-an-unknown-environment-rejected-and-recorded-with-its-error"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _matching(ct, event_name: str, marker: str, since) -> list[dict]:
    """Every ``event_name`` record since ``since`` whose requestParameters mention ``marker``."""
    out: dict[str, dict] = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            body = json.loads(event["CloudTrailEvent"])
            if marker in json.dumps(body.get("requestParameters") or {}):
                out[body["eventID"]] = body  # one record per event id
    return list(out.values())


def _await(ctx, ct, event_name: str, marker: str, since) -> list[dict]:
    """Poll event history with backoff until a matching record shows; raise when the wait ends."""
    left = ctx.time_left()
    cap = _HISTORY_WAIT_S if left is None else max(30.0, min(_HISTORY_WAIT_S, left - 45.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        out = _matching(ct, event_name, marker, since)
        if out:
            return out
        if time.monotonic() > deadline:
            raise AssertionError(f"no {event_name} record naming {marker!r} showed within {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _brief(body: dict) -> str:
    """The record minus caller identity and source address, cut for a failure message."""
    rest = {k: v for k, v in body.items() if k not in ("userIdentity", "sourceIPAddress")}
    return json.dumps(rest, default=str)[:260]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEnvironment naming an environment the application lacks is refused InvalidParameterValue,
    and CloudTrail records the write call with that error beside a served update.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.cloudtrail.html
    """
    eb = ctx.client("elasticbeanstalk")
    ct = ctx.client("cloudtrail")
    app = ctx.unique_name("sim2real-xsvc-ctupd-")
    missing_env = ctx.unique_name("s2r-nx-")[:40]

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    eb.create_application(
        ApplicationName=app,
        Description="sim2real audit trail refusal",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda n=app: eb.delete_application(ApplicationName=n, TerminateEnvByForce=True)))

    # Positive control: a served write on the same application.
    new_desc = "sim2real description after update"
    eb.update_application(ApplicationName=app, Description=new_desc)
    seen = eb.describe_applications(ApplicationNames=[app])["Applications"]
    assert [a.get("Description") for a in seen] == [new_desc], (
        f"UpdateApplication did not take effect: {[a.get('Description') for a in seen]!r}"
    )

    got = _refusal(lambda: eb.update_environment(
        ApplicationName=app, EnvironmentName=missing_env, Description="never applied"))
    expected_msg = f"No Environment found for EnvironmentName = '{missing_env}'."
    assert got == ("InvalidParameterValue", expected_msg), (
        f"UpdateEnvironment of an unknown environment answered {got!r}"
    )
    envs = eb.describe_environments(ApplicationName=app, IncludeDeleted=False)["Environments"]
    assert envs == [], f"the refused update left environments behind: {[e['EnvironmentName'] for e in envs]!r}"

    refused = _await(ctx, ct, "UpdateEnvironment", missing_env, since)
    assert len(refused) == 1, f"expected one UpdateEnvironment record for the name, got {len(refused)}"
    rec = refused[0]
    detail = _brief(rec)
    assert rec.get("eventSource") == "elasticbeanstalk.amazonaws.com", (
        f"eventSource was {rec.get('eventSource')!r}"
    )
    # The trail names the error by its exception shape, not the query-protocol code the caller sees.
    assert rec.get("errorCode") == "InvalidParameterValueException", f"errorCode was {rec.get('errorCode')!r}: {detail}"
    # The trail records a generic message in place of the one the caller receives.
    assert rec.get("errorMessage") == "An unknown error occurred", (
        f"errorMessage was {rec.get('errorMessage')!r}: {detail}"
    )
    assert rec.get("readOnly") is False, f"readOnly was {rec.get('readOnly')!r}: {detail}"
    assert rec.get("responseElements") is None, f"a refused call recorded a response: {detail}"
    params = rec.get("requestParameters") or {}
    assert (params.get("environmentName"), params.get("description")) == (missing_env, "never applied"), (
        f"requestParameters did not carry the requested environment and description: {sorted(params)!r}"
    )
    assert rec.get("recipientAccountId") == ctx.account, "recipientAccountId is not the caller's account"

    served = _await(ctx, ct, "UpdateApplication", app, since)
    assert len(served) == 1, f"expected one UpdateApplication record, got {len(served)}"
    ok = served[0]
    assert "errorCode" not in ok, f"the served UpdateApplication carried an errorCode: {_brief(ok)}"
    assert ok.get("readOnly") is False, f"UpdateApplication readOnly was {ok.get('readOnly')!r}"
    assert (ok.get("requestParameters") or {}).get("applicationName") == app, (
        f"UpdateApplication record did not name the application: {_brief(ok)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
