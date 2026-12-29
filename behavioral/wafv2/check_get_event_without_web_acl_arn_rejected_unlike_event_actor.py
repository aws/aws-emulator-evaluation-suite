"""get-event-without-web-acl-arn-rejected-unlike-event-actor."""
from __future__ import annotations

import re
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-event-without-web-acl-arn-rejected-unlike-event-actor"
GROUP = "api-security-events"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
NOT_FOUND = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _resolved(fn, attempts: int = 8):
    """``fn()``, retried with backoff while a new web ACL is still unavailable."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "WAFUnavailableEntityException"
                    or attempt == attempts - 1):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without an answer")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetEvent needs the web ACL ARN beside the event id and is refused without it, while
    GetEventActor looks an id up from Scope alone, because an actor spans web ACLs.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-api-security-monitoring.html
    """
    waf = ctx.client("wafv2")
    lax = ctx.client("wafv2", config=Config(parameter_validation=False))
    acl_name = ctx.unique_name("sim2real-evarn-")
    metrics = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
               "MetricName": acl_name}

    acl = waf.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=metrics, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = acl["Id"], acl["ARN"]

    def _drop_acl() -> None:
        token = waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl_id)["LockToken"]
        _resolved(lambda: waf.delete_web_acl(
            Name=acl_name, Scope=SCOPE, Id=acl_id, LockToken=token))

    ctx.on_cleanup(_teardown(_drop_acl, "WAFNonexistentItemException"))
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(acl_name)}/{re.escape(acl_id)}", acl_arn), (
        f"the web ACL ARN has an unexpected form: {acl_arn!r}"
    )

    probe_id = str(uuid.uuid4())

    with_arn = _refused(lambda: _resolved(lambda: waf.get_event(
        Scope=SCOPE, EventId=probe_id, WebAclArn=acl_arn)))
    assert with_arn == ("WAFNonexistentItemException", NOT_FOUND), (
        f"GetEvent naming the web ACL and an id it never produced answered {with_arn!r}"
    )

    without_arn = _refused(lambda: lax.get_event(Scope=SCOPE, EventId=probe_id))
    missing = (
        "Critical information is missing in your request: "
        f"GetEventRequest(scope={SCOPE}, eventId={probe_id}, webAclArn=null)."
    )
    assert without_arn == ("AccessDeniedException", missing), (
        f"GetEvent with the event id but no web ACL ARN answered {without_arn!r}"
    )

    actor = _refused(lambda: waf.get_event_actor(Scope=SCOPE, EventActorId=probe_id))
    assert actor == ("WAFNonexistentItemException", NOT_FOUND), (
        f"GetEventActor given only Scope and an id no actor carries answered {actor!r}"
    )

    listed = waf.list_events_by_web_acl(Scope=SCOPE, WebAclArn=acl_arn)
    assert listed["Events"] == [], (
        f"a web ACL with no rules lists events: {len(listed['Events'])} summaries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
