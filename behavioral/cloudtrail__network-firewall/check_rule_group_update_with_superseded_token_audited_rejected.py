"""rule-group-update-with-superseded-token-audited-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-group-update-with-superseded-token-audited-rejected"
GROUP = "audit"
SERVICES = ["cloudtrail", "network-firewall"]

_SOURCE = "network-firewall.amazonaws.com"
# Event history delivers a management event about 5 minutes after the call on average; this
# bounds the wait, capped by the run's own time left.
_AUDIT_WAIT_S = 1200.0
_POLL_S = 2.0
# Reads back off to this pause, so a slow delivery costs a few dozen lookups at most.
_POLL_CAP_S = 20.0
_STALE = "Update token isn't valid."
# An update token and a Network Firewall request id are each a lowercase UUID.
_UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_FIRST = 'drop tcp 192.0.2.0/24 any -> any 22 (msg:"first"; sid:7101; rev:1;)'
_SECOND = 'drop tcp 198.51.100.0/24 any -> any 22 (msg:"second"; sid:7102; rev:1;)'
_THIRD = 'drop tcp 203.0.113.0/24 any -> any 22 (msg:"third"; sid:7103; rev:1;)'


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` must raise; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _rules(rules: str) -> dict:
    return {"RulesSource": {"RulesString": rules}}


def _described(nfw, arn: str, token: str, budget_s: float = 60.0) -> dict:
    """DescribeRuleGroup once it answers with ``token``, the one the last accepted update returned."""
    deadline = time.monotonic() + budget_s
    held = nfw.describe_rule_group(RuleGroupArn=arn)
    while held["UpdateToken"] != token:
        assert time.monotonic() < deadline, f"the rule group never reported the token of the " \
                                            f"last accepted update within {budget_s:.0f} s"
        time.sleep(_POLL_S)
        held = nfw.describe_rule_group(RuleGroupArn=arn)
    return held


def _update_records(ct, request_ids: set[str], since: datetime.datetime) -> dict[str, dict]:
    """``{requestID: record}`` of the UpdateRuleGroup events delivered so far among ``request_ids``."""
    found: dict[str, dict] = {}
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "UpdateRuleGroup"}],
            StartTime=since,
        )
        for page in pages:
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID") in request_ids:
                    found[record["requestID"]] = record
    except ClientError as exc:
        # LookupEvents admits about two calls a second per account: a throttled read has simply
        # found nothing yet.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An UpdateRuleGroup holding a superseded update token is refused with InvalidTokenException,
    changes nothing, and is audited with that code and the token sent, beside the accepted updates.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_UpdateRuleGroup.html
    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/logging-using-cloudtrail.html
    """
    nfw, ct = ctx.client("network-firewall"), ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-nfwct-rg-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    made = nfw.create_rule_group(
        RuleGroupName=name, Type="STATEFUL", Capacity=10, RuleGroup=_rules(_FIRST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = made["RuleGroupResponse"]["RuleGroupArn"]
    ctx.on_cleanup(_gone(lambda: nfw.delete_rule_group(RuleGroupArn=arn),
                         "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:network-firewall:{re.escape(ctx.region)}:{ctx.account}:stateful-rulegroup/"
        rf"{re.escape(name)}", arn,
    ), "CreateRuleGroup returned an ARN that does not name the group in this account and Region"
    first_token = made["UpdateToken"]
    assert isinstance(first_token, str) and re.fullmatch(_UUID, first_token), (
        "CreateRuleGroup returned an update token that is not a UUID"
    )

    accepted = nfw.update_rule_group(
        RuleGroupArn=arn, UpdateToken=first_token, RuleGroup=_rules(_SECOND)
    )
    second_token = accepted["UpdateToken"]
    assert isinstance(second_token, str) and re.fullmatch(_UUID, second_token), (
        "the accepted UpdateRuleGroup returned an update token that is not a UUID"
    )
    assert second_token != first_token, "the accepted update returned the token it was sent"

    stale = _refusal(lambda: nfw.update_rule_group(
        RuleGroupArn=arn, UpdateToken=first_token, RuleGroup=_rules(_THIRD)
    ))
    assert stale[:2] == ("InvalidTokenException", _STALE), (
        f"an update holding the superseded token answered {stale[:2]!r}"
    )

    held_rules = _described(nfw, arn, second_token)["RuleGroup"]["RulesSource"]["RulesString"]
    assert held_rules == _SECOND, f"after the refused update the group holds {held_rules!r}"

    restored = nfw.update_rule_group(
        RuleGroupArn=arn, UpdateToken=second_token, RuleGroup=_rules(_THIRD)
    )
    after = _described(nfw, arn, restored["UpdateToken"])
    assert after["RuleGroup"]["RulesSource"]["RulesString"] == _THIRD, (
        f"the update holding the current token left {after['RuleGroup']['RulesSource']!r}"
    )

    ids = {
        "accepted": accepted["ResponseMetadata"]["RequestId"],
        "stale": stale[2],
        "restored": restored["ResponseMetadata"]["RequestId"],
    }
    for role, request_id in ids.items():
        assert isinstance(request_id, str) and re.fullmatch(_UUID, request_id), (
            f"the {role} update answered with a request id that is not a UUID"
        )
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 120.0))
    deadline = time.monotonic() + budget
    records, pause = _update_records(ct, set(ids.values()), since), _POLL_S
    while len(records) < len(ids):
        assert time.monotonic() < deadline, (
            f"within {budget:.0f} s CloudTrail delivered {len(records)} of the {len(ids)} updates"
        )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
        records.update(_update_records(ct, set(ids.values()) - set(records), since))

    by_role = {role: records[rid] for role, rid in ids.items()}
    for role, record in by_role.items():
        assert (record["eventSource"], record["readOnly"], record["awsRegion"]) == (
            _SOURCE, False, ctx.region
        ), f"the {role} update was recorded as {record['eventSource']!r} readOnly=" \
           f"{record['readOnly']!r} in {record['awsRegion']!r}"
        assert record["requestParameters"]["ruleGroupArn"] == arn, (
            f"the {role} update named {record['requestParameters'].get('ruleGroupArn')!r}"
        )

    sent = {role: r["requestParameters"]["updateToken"] for role, r in by_role.items()}
    assert sent == {"accepted": first_token, "stale": first_token, "restored": second_token}, (
        "the audited updateTokens do not match those sent: "
        f"{ {role: tok == first_token for role, tok in sent.items()}!r} (True = the first token)"
    )

    refused = by_role["stale"]
    assert (refused.get("errorCode"), refused.get("errorMessage")) == stale[:2], (
        f"the refused update was audited as {refused.get('errorCode')!r} "
        f"{refused.get('errorMessage')!r}"
    )
    assert refused.get("responseElements") is None, (
        f"the refused update recorded responseElements {refused['responseElements']!r}"
    )
    for role in ("accepted", "restored"):
        assert "errorCode" not in by_role[role], (
            f"the {role} update was audited with {by_role[role].get('errorCode')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
