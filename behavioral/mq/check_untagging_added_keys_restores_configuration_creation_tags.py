"""untagging-added-keys-restores-configuration-creation-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagging-added-keys-restores-configuration-creation-tags"
GROUP = "state"
SERVICES = ["mq"]

_POLL_BUDGET_S = 60.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_become(mq, arn: str, want: dict, budget_s: float) -> dict:
    """Read ListTags until it equals ``want``; raise naming the last answer when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = mq.list_tags(ResourceArn=arn)["Tags"]
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTags settled on {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags given at CreateConfiguration list back; adding two keys extends that set, and deleting
    exactly those keys returns ListTags to the creation set, values untouched.
    """
    mq = ctx.client("mq")
    left = ctx.time_left()
    budget = _POLL_BUDGET_S if left is None else max(5.0, min(_POLL_BUDGET_S, left - 30.0))
    name = ctx.unique_name("sim2real-mqtagset-")
    born = {"sim2real": CHECK, "cost-center": "ledger-7"}

    created = mq.create_configuration(EngineType="ACTIVEMQ", Name=name, Tags=born)
    config_id = created["Id"]
    arn = created["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: mq.delete_configuration(ConfigurationId=config_id), "NotFoundException")
    )
    assert re.fullmatch(r"c-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", config_id), (
        f"configuration Id has an unexpected shape: {len(config_id)} characters"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:mq:{re.escape(ctx.region)}:{ctx.account}:configuration:{re.escape(config_id)}", arn
    ), (
        f"configuration ARN has an unexpected shape: {arn!r}"
    )

    before = _tags_become(mq, arn, born, budget)

    extra = {"rotation": "weekly", "owner-team": "Example Corp"}
    mq.create_tags(ResourceArn=arn, Tags=extra)
    _tags_become(mq, arn, {**born, **extra}, budget)

    mq.delete_tags(ResourceArn=arn, TagKeys=sorted(extra))
    after = _tags_become(mq, arn, before, budget)
    assert after == born, f"after untagging the added keys ListTags is {after!r}, expected {born!r}"

    described = mq.describe_configuration(ConfigurationId=config_id)
    assert described.get("Tags") == born, (
        f"DescribeConfiguration reports tags {described.get('Tags')!r}, expected {born!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
