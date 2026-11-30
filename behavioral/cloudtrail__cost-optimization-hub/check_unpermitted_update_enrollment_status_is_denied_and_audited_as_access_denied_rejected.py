"""unpermitted-update-enrollment-status-is-denied-and-audited-as-access-denied-rejected."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unpermitted-update-enrollment-status-is-denied-and-audited-as-access-denied-rejected"
GROUP = "eventing"
SERVICES = ["cloudtrail", "cost-optimization-hub"]

# Cost Optimization Hub serves one endpoint, in us-east-1, and its events land in that Region's
# event history: a region-pinned service, not a literal choice.
_HUB_REGION = "us-east-1"
_SOURCE = "cost-optimization-hub.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_POLL_S = 2.0
_MAX_PAGES = 20
_ATTEMPTS = 10
_SLOWED = ("ThrottlingException", "Throttling")
_ACTION = "cost-optimization-hub:UpdateEnrollmentStatus"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_inline(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _until_permitted(call):
    """``call()`` once the new role's grant has propagated: bounded, backing off from 1 s."""
    pause = 1.0
    for attempt in range(_ATTEMPTS):
        try:
            return call()
        except ClientError as exc:
            if not exc.response["Error"]["Code"].startswith("AccessDenied") or attempt == _ATTEMPTS - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _join_key(response: dict) -> str:
    """The SDK request id, UUID-shaped, that CloudTrail stores as the event's requestID."""
    rid = response["ResponseMetadata"]["RequestId"]
    assert _UUID.fullmatch(rid or ""), f"request id is not a UUID ({len(rid or '')} chars)"
    return rid


def _set_status(hub, status: str) -> None:
    hub.update_enrollment_status(status=status)


def _lookup(trail, wanted: dict[str, str], since: datetime.datetime) -> dict[str, dict]:
    """Delivered records for ``wanted`` ({request id: event name}), keyed by request id."""
    caught: dict[str, dict] = {}
    for name in sorted(set(wanted.values())):
        query = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
            "StartTime": since,
        }
        for _ in range(_MAX_PAGES):
            try:
                page = trail.lookup_events(**query)
            except ClientError as exc:
                if exc.response["Error"]["Code"] in _SLOWED:
                    break  # LookupEvents allows 2 calls a second; the next round reads again
                raise
            for row in page.get("Events", []):
                rec = json.loads(row["CloudTrailEvent"])
                if wanted.get(rec.get("requestID")) == name:
                    caught[rec["requestID"]] = rec
            if not page.get("NextToken"):
                break
            query["NextToken"] = page["NextToken"]
    return caught


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c7",
    "concern:eventing",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
    "resource:account-singleton:cost-optimization-hub-enrollment",
)
def run(ctx) -> None:
    """A role granted only ListEnrollmentStatuses is refused UpdateEnrollmentStatus, the enrollment
    stays put, and CloudTrail records the refusal as AccessDenied beside the permitted read.

    Reference: https://docs.aws.amazon.com/cost-management/latest/userguide/logging-with-cloudtrail.html
    """
    hub = ctx.client("cost-optimization-hub", region=_HUB_REGION)
    trail = ctx.client("cloudtrail", region=_HUB_REGION)
    iam, sts = ctx.client("iam"), ctx.client("sts")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    rows = hub.list_enrollment_statuses().get("items", [])
    initial = rows[0]["status"] if rows else "Inactive"
    ctx.on_cleanup(lambda status=initial: _set_status(hub, status))
    opted = hub.update_enrollment_status(status="Active")
    assert opted.get("status") == "Active", f"the caller's own opt-in answered {opted.get('status')!r}"

    role = ctx.unique_name("sim2real-coh-reader-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )
    ctx.on_cleanup(lambda name=role: _drop_role(iam, name))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "cost-optimization-hub:ListEnrollmentStatuses",
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="list-only", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(lambda name=role: _drop_inline(iam, name, "list-only"))

    session = "coh-audit"
    issued = _until_permitted(
        lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{role}", RoleSessionName=session)
    )["Credentials"]
    keys = {
        "aws_access_key_id": issued["AccessKeyId"],
        "aws_secret_access_key": issued["SecretAccessKey"],
        "aws_session_token": issued["SessionToken"],
    }
    limited = ctx.client("cost-optimization-hub", region=_HUB_REGION, creds=keys)
    # The principal AWS names in the denial is the session STS reports for these credentials.
    principal = ctx.client("sts", creds=keys).get_caller_identity()["Arn"]
    assert principal.split(":")[2:5] == ["sts", "", ctx.account], (
        "the role session's caller identity is not an STS principal of this account"
    )
    assert principal.endswith(f":assumed-role/{role}/{session}"), (
        "the role session's caller identity does not name the assumed role and session"
    )

    # Positive control: the granted read works for the role, so its grant has taken effect.
    allowed = _until_permitted(limited.list_enrollment_statuses)
    allowed_id = _join_key(allowed)
    seen_status = [i.get("status") for i in allowed.get("items", [])]
    assert seen_status[:1] == ["Active"], f"the role read enrollment {seen_status!r}"

    try:
        accepted = limited.update_enrollment_status(status="Inactive")
    except ClientError as exc:
        denial = exc.response
    else:
        raise AssertionError(f"the ungranted update was accepted: {accepted.get('status')!r}")
    got = (denial["Error"]["Code"], denial["Error"]["Message"])
    shown = got[1].replace(principal, "<role session>")
    assert got[0] == "AccessDeniedException", f"the ungranted update answered {got[0]!r}: {shown!r}"
    for fragment in ("is not authorized to perform", _ACTION, principal):
        assert fragment in got[1], f"the denial message lacks a stable part: {shown!r}"
    # IAM names the principal and the action up front; the resource and reason clauses between
    # vary with the policy that decided, so only the two ends are graded.
    message = denial["Error"]["Message"]
    assert message.startswith(f"User: {principal} is not authorized to perform: {_ACTION}"), (
        f"the denial does not open with the role session and the action: {shown!r}"
    )
    assert message.endswith(f"{_ACTION} action"), f"the denial does not close on the action: {shown!r}"
    denied_id = _join_key(denial)
    assert denied_id != allowed_id, "the read and the refused update answered with one request id"

    after = [i.get("status") for i in hub.list_enrollment_statuses().get("items", [])]
    assert after[:1] == ["Active"], f"the refused opt-out still moved enrollment to {after!r}"

    wanted = {allowed_id: "ListEnrollmentStatuses", denied_id: "UpdateEnrollmentStatus"}
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    found = _lookup(trail, wanted, since)
    while set(found) != set(wanted):
        late = sorted(wanted[r] for r in wanted if r not in found)
        assert time.monotonic() < deadline, (
            f"CloudTrail delivered nothing for {late} within {_DELIVERY_BUDGET_S:.0f} s"
        )
        time.sleep(_POLL_S)
        found = _lookup(trail, wanted, since)

    for rid, name in wanted.items():
        rec = found[rid]
        assert rec.get("eventSource") == _SOURCE, f"{name}: eventSource {rec.get('eventSource')!r}"
        assert rec.get("managementEvent") is True, f"{name}: managementEvent {rec.get('managementEvent')!r}"
        ident = rec.get("userIdentity") or {}
        assert (ident.get("type"), ident.get("arn")) == ("AssumedRole", principal), (
            f"{name}: the caller recorded is not the role session the check assumed "
            f"(type {ident.get('type')!r})"
        )

    read = found[allowed_id]
    assert "errorCode" not in read, f"the permitted read recorded {read.get('errorCode')!r}"
    assert read.get("readOnly") is True, f"ListEnrollmentStatuses readOnly {read.get('readOnly')!r}"
    refused = found[denied_id]
    assert refused.get("errorCode") == "AccessDenied", (
        f"the refused update recorded errorCode {refused.get('errorCode')!r}, expected 'AccessDenied'"
    )
    trail_text = refused.get("errorMessage")
    assert isinstance(trail_text, str) and trail_text, (
        f"the refused update recorded errorMessage {trail_text!r}"
    )
    for fragment in (_ACTION, principal):
        assert fragment in trail_text, (
            "the refused update's errorMessage lacks the action or the role session: "
            f"{trail_text.replace(principal, '<role session>')!r}"
        )
    assert refused.get("readOnly") is False, f"UpdateEnrollmentStatus readOnly {refused.get('readOnly')!r}"
    assert refused.get("responseElements") is None, (
        f"the refused update recorded responseElements {refused.get('responseElements')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
