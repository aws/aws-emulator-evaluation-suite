"""alarm-mute-rule-list-summary-matches-get-across-an-overwrite."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-mute-rule-list-summary-matches-get-across-an-overwrite"
GROUP = "relation"
SERVICES = ["cloudwatch"]

_SHARED = ("AlarmMuteRuleArn", "ExpireDate", "LastUpdatedTimestamp", "MuteType", "Status")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summaries(cw, **filters) -> dict:
    """Every ListAlarmMuteRules summary, keyed by ARN, across all pages."""
    out: dict = {}
    for page in cw.get_paginator("list_alarm_mute_rules").paginate(**filters):
        for item in page["AlarmMuteRuleSummaries"]:
            out[item["AlarmMuteRuleArn"]] = item
    return out


def _view(record: dict) -> dict:
    return {k: record.get(k) for k in _SHARED}


def _agreeing_summary(cw, got: dict, ctx) -> dict:
    """Poll the list until its summary of the rule equals the Get view on every shared field."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    while True:
        summary = _summaries(cw).get(got["AlarmMuteRuleArn"])
        if summary is not None and _view(summary) == _view(got):
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the listed summary never matched GetAlarmMuteRule: list {_view(summary) if summary else None!r} "
                f"vs get {_view(got)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a recurring and a one-time mute rule, the ListAlarmMuteRules summary and GetAlarmMuteRule
    agree on ARN, ExpireDate, LastUpdatedTimestamp, MuteType and Status, also after an overwrite.
    """
    cw = ctx.client("cloudwatch")
    # Mute rule dates carry minute precision only.
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    recurring = ctx.unique_name("sim2real-behav-mutesum-r-")
    first_expiry = now + timedelta(days=2)
    hourly = {"Schedule": {"Expression": "cron(0 * * * ?)", "Duration": "PT1H", "Timezone": "UTC"}}
    cw.put_alarm_mute_rule(
        Name=recurring,
        Rule=hourly,
        StartDate=now - timedelta(hours=1),
        ExpireDate=first_expiry,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: cw.delete_alarm_mute_rule(AlarmMuteRuleName=recurring), "ResourceNotFoundException")
    )

    one_time = ctx.unique_name("sim2real-behav-mutesum-o-")
    at = now + timedelta(days=30)
    cw.put_alarm_mute_rule(
        Name=one_time,
        Rule={"Schedule": {"Expression": f"at({at.strftime('%Y-%m-%dT%H:%M')})", "Duration": "PT2H", "Timezone": "UTC"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: cw.delete_alarm_mute_rule(AlarmMuteRuleName=one_time), "ResourceNotFoundException")
    )

    got_r = cw.get_alarm_mute_rule(AlarmMuteRuleName=recurring)
    got_o = cw.get_alarm_mute_rule(AlarmMuteRuleName=one_time)
    for name, got in ((recurring, got_r), (one_time, got_o)):
        assert re.fullmatch(
            r"arn:aws[a-z-]*:cloudwatch:[a-z0-9-]+:\d{12}:alarm-mute-rule:" + re.escape(name), got["AlarmMuteRuleArn"]
        ), f"GetAlarmMuteRule returned an ARN of unexpected shape: {got['AlarmMuteRuleArn']!r}"
    assert got_r["ExpireDate"] == first_expiry, f"recurring rule ExpireDate {got_r['ExpireDate']!r}, sent {first_expiry!r}"
    assert got_r["Status"] == "ACTIVE", f"an hourly rule inside its dates reported {got_r['Status']!r}"
    assert got_o["Status"] == "SCHEDULED", f"a one-time rule 30 days out reported {got_o['Status']!r}"
    assert got_o["MuteType"] == "one-time", f"an at() rule reported MuteType {got_o['MuteType']!r}"
    assert got_r["MuteType"] != got_o["MuteType"], f"a cron() rule reported the at() MuteType {got_r['MuteType']!r}"

    _agreeing_summary(cw, got_r, ctx)
    _agreeing_summary(cw, got_o, ctx)

    scheduled = _summaries(cw, Statuses=["SCHEDULED"])
    assert got_o["AlarmMuteRuleArn"] in scheduled, "the SCHEDULED filter omitted the one-time rule"
    assert got_r["AlarmMuteRuleArn"] not in scheduled, "the SCHEDULED filter listed the ACTIVE recurring rule"

    second_expiry = now + timedelta(days=5)
    cw.put_alarm_mute_rule(
        Name=recurring,
        Rule=hourly,
        StartDate=now - timedelta(hours=1),
        ExpireDate=second_expiry,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    regot = cw.get_alarm_mute_rule(AlarmMuteRuleName=recurring)
    assert regot["AlarmMuteRuleArn"] == got_r["AlarmMuteRuleArn"], "the overwrite gave the rule a new ARN"
    assert regot["ExpireDate"] == second_expiry, f"after the overwrite Get reports ExpireDate {regot['ExpireDate']!r}"
    # Minute precision: an overwrite in the same minute may report the same LastUpdatedTimestamp.
    assert regot["LastUpdatedTimestamp"] >= got_r["LastUpdatedTimestamp"], (
        f"LastUpdatedTimestamp went back: {got_r['LastUpdatedTimestamp']!r} then {regot['LastUpdatedTimestamp']!r}"
    )
    summary = _agreeing_summary(cw, regot, ctx)
    assert summary["ExpireDate"] == second_expiry, f"the list kept ExpireDate {summary['ExpireDate']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
