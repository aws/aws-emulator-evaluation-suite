"""repository-triggers-put-replaces-the-set-and-get-returns-each-member."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-triggers-put-replaces-the-set-and-get-returns-each-member"
GROUP = "triggers"
SERVICES = ["codecommit"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _by_name(triggers: list) -> dict:
    named = {t["name"]: t for t in triggers}
    assert len(named) == len(triggers), f"trigger names repeat in {triggers!r}"
    return named


def _same_trigger(sent: dict, got: dict) -> None:
    """Each member the put carried reads back with the value it was given."""
    name = sent["name"]
    assert got.get("destinationArn") == sent["destinationArn"], (
        f"trigger {name!r} destinationArn read back as {got.get('destinationArn')!r}"
    )
    assert sorted(got.get("events") or []) == sorted(sent["events"]), (
        f"trigger {name!r} events read back as {got.get('events')!r}, expected {sent['events']!r}"
    )
    assert sorted(got.get("branches") or []) == sorted(sent["branches"]), (
        f"trigger {name!r} branches read back as {got.get('branches')!r}, expected {sent['branches']!r}"
    )
    if "customData" in sent:
        assert got.get("customData") == sent["customData"], (
            f"trigger {name!r} customData read back as {got.get('customData')!r}, expected {sent['customData']!r}"
        )


def _put(cc, repo: str, triggers: list) -> str:
    config_id = cc.put_repository_triggers(repositoryName=repo, triggers=triggers)["configurationId"]
    assert isinstance(config_id, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", config_id
    ), f"configurationId is not a lowercase UUID: {type(config_id).__name__} of length {len(config_id or '')}"
    return config_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetRepositoryTriggers returns every member PutRepositoryTriggers set, and each put replaces
    the whole trigger set, down to an empty list, under the configurationId that put returned.
    """
    cc = ctx.client("codecommit")
    sns = ctx.client("sns")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-trig-set-"), Tags=[{"Key": "sim2real", "Value": "trig-set"}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-trig-set-.+", topic_arn), (
        f"topic ARN has an unexpected form: {topic_arn!r}"
    )

    repo = ctx.unique_name("sim2real-trig-set-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "trig-set"})
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )

    ref_watch = {
        "name": "ref-create-delete",
        "destinationArn": topic_arn,
        "customData": "release-channel-7 <ops> & ✓",
        "branches": ["trunk", "release/1.x"],
        "events": ["createReference", "deleteReference"],
    }
    push_watch = {
        "name": "every-branch-update",
        "destinationArn": topic_arn,
        "branches": [],
        "events": ["updateReference"],
    }
    first_id = _put(cc, repo, [ref_watch, push_watch])

    first = cc.get_repository_triggers(repositoryName=repo)
    assert first.get("configurationId") == first_id, "GetRepositoryTriggers names another configuration"
    first_set = _by_name(first.get("triggers") or [])
    assert set(first_set) == {ref_watch["name"], push_watch["name"]}, (
        f"triggers read back as {sorted(first_set)!r}, expected both that were put"
    )
    _same_trigger(ref_watch, first_set[ref_watch["name"]])
    _same_trigger(push_watch, first_set[push_watch["name"]])

    everything = {"name": "all-events", "destinationArn": topic_arn, "branches": ["trunk"], "events": ["all"]}
    second_id = _put(cc, repo, [everything])
    second = cc.get_repository_triggers(repositoryName=repo)
    assert second.get("configurationId") == second_id, "GetRepositoryTriggers names another configuration"
    second_set = _by_name(second.get("triggers") or [])
    assert set(second_set) == {everything["name"]}, (
        f"after the second put the triggers are {sorted(second_set)!r}; a put must replace the whole set"
    )
    _same_trigger(everything, second_set[everything["name"]])

    cleared_id = _put(cc, repo, [])
    cleared = cc.get_repository_triggers(repositoryName=repo)
    assert cleared.get("configurationId") == cleared_id, "GetRepositoryTriggers names another configuration"
    assert (cleared.get("triggers") or []) == [], (
        f"an empty put left triggers in place: {cleared.get('triggers')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
