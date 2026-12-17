"""composite-alarm-rule-grammar-and-suppressor-refusals-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "composite-alarm-rule-grammar-and-suppressor-refusals-rejected"
GROUP = "composite-alarms"
SERVICES = ["cloudwatch"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_RULE_MAX = 10240


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the put to be refused, but it succeeded: {result!r}")


def _padded(head: str, size: int) -> str:
    """``head`` followed by ' OR FALSE' and ' OR TRUE' terms, exactly ``size`` characters long."""
    room = size - len(head)
    assert room >= 63, f"no exact padding for {room} characters"
    nines = room % 8
    eights = (room - 9 * nines) // 8
    return head + " OR FALSE" * nines + " OR TRUE" * eights


def _composites(cw, *names: str) -> dict:
    found = cw.describe_alarms(AlarmNames=list(names), AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    return {a["AlarmName"]: a for a in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutCompositeAlarm refuses (ValidationError, 400, no composite left) a lower-case function, a dangling
    AND, a 10240-character OR TRUE chain as too complex, a 10241-character rule by length and incomplete
    or non-alarm suppressors; AT_LEAST, the complete forms and a 10240-character few-term rule are stored."""
    cw = ctx.client("cloudwatch")
    child = ctx.unique_name("sim2real-cwc-")
    # A child whose name is padded to a fixed 240 characters, so a few terms fill the length limit.
    wide = ctx.unique_name("sim2real-cwc-")
    wide += "w" * (240 - len(wide))
    for name in (child, wide):
        cw.put_metric_alarm(
            AlarmName=name, Namespace=ctx.unique_name("AlarmEdge/"), MetricName="Errors",
            Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold", Tags=_TAG,
        )
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    refused = ctx.unique_name("sim2real-cwc-")
    # Registered before the refused puts: a target that wrongly accepts one still has it removed.
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[refused]), "ResourceNotFound"))
    topic_arn = f"arn:aws:sns:{ctx.region}:{ctx.account}:{ctx.unique_name('sim2real-cwc-')}"
    long_rule = _padded(f'ALARM("{child}")', _RULE_MAX)
    term = f'ALARM("{wide}")'
    few = " OR ".join([term] * ((_RULE_MAX - 63 + 4) // (len(term) + 4)))
    few_at_max = _padded(few, _RULE_MAX)
    few_past_max = _padded(few, _RULE_MAX + 1)
    lengths = (len(long_rule), len(few_at_max), len(few_past_max))
    assert lengths == (_RULE_MAX, _RULE_MAX, _RULE_MAX + 1), f"built rules of {lengths!r} characters"
    dangling = f'ALARM("{child}") AND'
    cases = {
        "lower-case-function": {"AlarmRule": f'alarm("{child}")'},
        "dangling-and": {"AlarmRule": dangling},
        "or-chain-at-max-length": {"AlarmRule": long_rule},
        "few-terms-past-max-length": {"AlarmRule": few_past_max},
        "wait-period-without-suppressor": {"AlarmRule": f'ALARM("{child}")', "ActionsSuppressorWaitPeriod": 60},
        "suppressor-sns-topic": {
            "AlarmRule": f'ALARM("{child}")', "ActionsSuppressor": topic_arn,
            "ActionsSuppressorWaitPeriod": 60, "ActionsSuppressorExtensionPeriod": 60,
        },
        "suppressor-without-extension": {
            "AlarmRule": f'ALARM("{child}")', "ActionsSuppressor": child, "ActionsSuppressorWaitPeriod": 60,
        },
    }
    got = {}
    for case, extra in cases.items():
        got[case] = _refusal(lambda e=extra: cw.put_composite_alarm(AlarmName=refused, Tags=_TAG, **e))
        assert _composites(cw, refused) == {}, f"the refused {case} put left composite {refused!r} behind"

    # The expected-token list after "must be:" enumerates the grammar, so only its presence is graded.
    tokens = {}
    for case in ("lower-case-function", "dangling-and"):
        status, code, message = got.pop(case)
        tokens[case] = (status, code, re.sub(r"must be: .+\]\Z", "must be: <tokens>]", message))
    assert tokens == {
        "lower-case-function": (
            400, "ValidationError", "Error in AlarmRule [Unsupported token 'alarm' at char 0, must be: <tokens>]"),
        "dangling-and": (
            400, "ValidationError",
            f"Error in AlarmRule [Unsupported token '<EOF>' at char {len(dangling)}, must be: <tokens>]"),
    }, f"grammar refusals were {tokens!r}"
    # The length refusal echoes the whole rule sent, so that value is masked and the rest compared.
    status, code, message = got.pop("few-terms-past-max-length")
    masked = re.sub(r"\A1 validation error detected: Value '.+' at 'alarmRule'",
                    "1 validation error detected: Value '<rule>' at 'alarmRule'", message, flags=re.S)
    assert (status, code, masked) == (
        400, "ValidationError",
        "1 validation error detected: Value '<rule>' at 'alarmRule' failed to satisfy constraint: "
        "Member must have length less than or equal to 10240",
    ), f"the {_RULE_MAX + 1}-character rule was refused with {(status, code, masked[-160:])!r}"
    assert got == {
        "or-chain-at-max-length": (
            400, "ValidationError", "Error in AlarmRule [Rule expression is too complex and cannot be supported]"),
        "wait-period-without-suppressor": (
            400, "ValidationError", "ActionsSuppressorWaitPeriod requires an ActionSuppressor"),
        "suppressor-sns-topic": (
            400, "ValidationError", "ActionsSuppressor must be a valid CloudWatch Alarm ARN or an Alarm name"),
        "suppressor-without-extension": (
            400, "ValidationError", "ActionsSuppressorExtensionPeriod must not be null"),
    }, f"refusals were {got!r}"

    controls = {
        "at-least": f'AT_LEAST(1, ALARM, ("{child}"))',
        "upper-case": f'ALARM("{child}")',
        "complete-and": f'ALARM("{child}") AND TRUE',
        "few-terms-at-max-length": few_at_max,
    }
    names = {}
    for case, rule in controls.items():
        name = ctx.unique_name("sim2real-cwc-")
        extra = {}
        if case == "upper-case":
            extra = {"ActionsSuppressor": child, "ActionsSuppressorWaitPeriod": 60,
                     "ActionsSuppressorExtensionPeriod": 120}
        cw.put_composite_alarm(AlarmName=name, AlarmRule=rule, Tags=_TAG, **extra)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))
        names[case] = name

    stored = _composites(cw, *names.values())
    rules = {case: stored[name]["AlarmRule"] for case, name in names.items() if name in stored}
    assert rules == controls, f"stored rules were {rules!r}"
    kept = stored[names["upper-case"]]
    suppressor = (kept.get("ActionsSuppressor"), kept.get("ActionsSuppressorWaitPeriod"),
                  kept.get("ActionsSuppressorExtensionPeriod"))
    assert suppressor == (child, 60, 120), f"suppressor stored as {suppressor!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
