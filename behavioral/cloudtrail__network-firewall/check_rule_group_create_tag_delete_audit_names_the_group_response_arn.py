"""rule-group-create-tag-delete-audit-names-the-group-response-arn."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-group-create-tag-delete-audit-names-the-group-response-arn"
GROUP = "audit"
SERVICES = ["cloudtrail", "network-firewall"]

_SOURCE = "network-firewall.amazonaws.com"
# Event history delivers a management event about 5 minutes after the call on average; this
# bounds the wait, capped by the run's own time left.
_AUDIT_WAIT_S = 1200.0
_GONE_WAIT_S = 300.0
# An update token and a Network Firewall request id are each a lowercase UUID.
_UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_POLL_S = 2.0
# Reads back off to this pause, so a slow delivery costs a few dozen lookups at most.
_POLL_CAP_S = 20.0
_NOT_FOUND = "No object with the provided name or resource identifier was found"
_RULES = 'drop tcp 192.0.2.0/24 any -> any 3389 (msg:"rdp"; sid:7401; rev:1;)'


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` must raise; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _audited(ct, wanted: dict[str, str], since: datetime.datetime) -> dict[str, dict]:
    """``{eventName: record}`` for each wanted (eventName -> request id) pair delivered so far."""
    found: dict[str, dict] = {}
    for name, request_id in wanted.items():
        try:
            pages = ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                StartTime=since,
            )
            for page in pages:
                for event in page.get("Events", []):
                    record = json.loads(event["CloudTrailEvent"])
                    if record.get("requestID") == request_id:
                        found[name] = record
        except ClientError as exc:
            # LookupEvents admits about two calls a second per account: a throttled read has
            # simply found nothing yet.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
    return found


def _until_gone(nfw, arn: str, budget_s: float) -> tuple[str, str]:
    """The refusal DescribeRuleGroup answers once the deleted group no longer describes."""
    deadline, pause = time.monotonic() + budget_s, _POLL_S
    while True:
        try:
            status = nfw.describe_rule_group(RuleGroupArn=arn)["RuleGroupResponse"]["RuleGroupStatus"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert time.monotonic() < deadline, f"the deleted group still describes as {status!r}"
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRuleGroup, TagResource and DeleteRuleGroup are each audited as write events naming the
    group: the create's record carries the ARN and update token the call returned.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/logging-using-cloudtrail.html
    """
    nfw, ct = ctx.client("network-firewall"), ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-nfwct-rg-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    made = nfw.create_rule_group(
        RuleGroupName=name, Type="STATEFUL", Capacity=20,
        RuleGroup={"RulesSource": {"RulesString": _RULES}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = made["RuleGroupResponse"]["RuleGroupArn"]
    ctx.on_cleanup(_gone(lambda: nfw.delete_rule_group(RuleGroupArn=arn),
                         "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:network-firewall:{re.escape(ctx.region)}:{ctx.account}:stateful-rulegroup/"
        rf"{re.escape(name)}", arn,
    ), "CreateRuleGroup returned an ARN that does not name the group in this account and Region"
    token = made["UpdateToken"]
    assert isinstance(token, str) and re.fullmatch(_UUID, token), (
        "CreateRuleGroup returned an update token that is not a UUID"
    )

    tagged = nfw.tag_resource(ResourceArn=arn, Tags=[{"Key": "sim2real-stage", "Value": "audit"}])
    dropped = nfw.delete_rule_group(RuleGroupArn=arn)
    assert dropped["RuleGroupResponse"]["RuleGroupArn"] == arn, (
        "DeleteRuleGroup answered for another group"
    )
    absent = _until_gone(nfw, arn, _GONE_WAIT_S)
    assert absent == ("ResourceNotFoundException", _NOT_FOUND), (
        f"DescribeRuleGroup of the deleted group answered {absent!r}"
    )

    wanted = {
        "CreateRuleGroup": made["ResponseMetadata"]["RequestId"],
        "TagResource": tagged["ResponseMetadata"]["RequestId"],
        "DeleteRuleGroup": dropped["ResponseMetadata"]["RequestId"],
    }
    for event_name, request_id in wanted.items():
        assert isinstance(request_id, str) and re.fullmatch(_UUID, request_id), (
            f"{event_name} answered with a request id that is not a UUID"
        )
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 120.0))
    deadline = time.monotonic() + budget
    records, pause = _audited(ct, wanted, since), _POLL_S
    while set(records) != set(wanted):
        assert time.monotonic() < deadline, (
            f"within {budget:.0f} s CloudTrail delivered only {sorted(records)} of {sorted(wanted)}"
        )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
        pending = {k: v for k, v in wanted.items() if k not in records}
        records.update(_audited(ct, pending, since))

    for event_name, record in records.items():
        assert (record["eventSource"], record["readOnly"], record["awsRegion"]) == (
            _SOURCE, False, ctx.region
        ), f"{event_name} was recorded as {record['eventSource']!r} readOnly=" \
           f"{record['readOnly']!r} in {record['awsRegion']!r}"
        assert "errorCode" not in record, f"{event_name} was audited with {record['errorCode']!r}"

    create = records["CreateRuleGroup"]
    sent = create["requestParameters"]
    assert (sent["ruleGroupName"], sent["type"], sent["capacity"]) == (name, "STATEFUL", 20), (
        f"CreateRuleGroup recorded requestParameters {sent!r}"
    )
    returned = create["responseElements"]
    assert returned["ruleGroupResponse"]["ruleGroupArn"] == arn, (
        f"CreateRuleGroup recorded responseElements {returned!r}"
    )
    assert returned["updateToken"] == token, (
        "the audited updateToken differs from the one CreateRuleGroup returned"
    )
    assert records["TagResource"]["requestParameters"]["resourceArn"] == arn, (
        f"TagResource recorded {records['TagResource']['requestParameters']!r}"
    )
    assert records["DeleteRuleGroup"]["requestParameters"]["ruleGroupArn"] == arn, (
        f"DeleteRuleGroup recorded {records['DeleteRuleGroup']['requestParameters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
