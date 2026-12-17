"""create-topic-rule-name-with-space-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-rule-name-with-space-rejected"
GROUP = "topic-rule"
SERVICES = ["iot"]


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rule_names(iot, topic: str) -> set:
    names = set()
    for page in iot.get_paginator("list_topic_rules").paginate(topic=topic):
        names.update(r["ruleName"] for r in page["rules"])
    return names


def _delete_if_listed(iot, name: str, topic: str) -> None:
    """Delete rule ``name`` only if it was stored, so a wrongly accepted create does not leak."""
    if name in _rule_names(iot, topic):
        iot.delete_topic_rule(ruleName=name)


def _delete_topic_rule_checked(iot, **kwargs) -> None:
    """DeleteTopicRule; its UnauthorizedException counts as done only once ListTopicRules stops
    listing the rule, read again for up to 10 s since the listing can lag a delete."""
    import time

    try:
        iot.delete_topic_rule(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "UnauthorizedException":
            raise
        deadline = time.monotonic() + 10
        while True:
            names, token = set(), None
            try:
                while True:
                    page = iot.list_topic_rules(**({"nextToken": token} if token else {}))
                    names.update(r.get("ruleName") for r in page.get("rules", []))
                    token = page.get("nextToken")
                    if not token:
                        break
            except Exception:
                raise exc
            if kwargs["ruleName"] not in names:
                return
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopicRule refuses a rule name containing a space and stores nothing under it, while
    the same name with an underscore in place of the space is created and listed for its topic.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real_tr_").replace("-", "_")
    topic = f"sim2real/{stem}/in"
    payload = {
        "sql": f"SELECT * FROM '{topic}'",
        "actions": [],
        "ruleDisabled": True,
        "awsIotSqlVersion": "2016-03-23",
    }
    spaced = f"{stem} space"
    control = f"{stem}_space"

    iot.create_topic_rule(ruleName=control, topicRulePayload=payload)
    ctx.on_cleanup(
        _teardown(lambda n=control: _delete_topic_rule_checked(iot, ruleName=n))
    )
    stored = iot.get_topic_rule(ruleName=control)["rule"]
    assert stored["ruleName"] == control and stored["sql"] == payload["sql"], (
        f"the underscore name read back as {stored.get('ruleName')!r} with sql {stored.get('sql')!r}"
    )

    ctx.on_cleanup(lambda n=spaced, t=topic: _delete_if_listed(iot, n, t))
    code, message = _refusal(
        lambda: iot.create_topic_rule(ruleName=spaced, topicRulePayload=payload))
    assert code == "InvalidRequestException", f"a rule name with a space gave code {code!r}"
    # the refused name sits between a fixed prefix and the constraint the member broke
    assert (
        message.startswith("1 validation error detected: Value '")
        and message.endswith(
            "' at 'ruleName' failed to satisfy constraint: Member must satisfy regular "
            "expression pattern: ^[a-zA-Z0-9_]+$")
        and spaced in message
    ), f"a rule name with a space gave message {message!r}"

    names = _rule_names(iot, topic)
    assert control in names, f"the control rule is missing from its topic's rules: {sorted(names)!r}"
    assert spaced not in names, f"the refused name was stored: {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
