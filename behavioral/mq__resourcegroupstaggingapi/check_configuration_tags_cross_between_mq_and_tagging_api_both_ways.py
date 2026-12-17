"""configuration-tags-cross-between-mq-and-tagging-api-both-ways."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-tags-cross-between-mq-and-tagging-api-both-ways"
GROUP = "tagging"
SERVICES = ["mq", "resourcegroupstaggingapi"]

_SETTLE_BUDGET_S = 120.0


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(probe, what: str, budget_s: float = _SETTLE_BUDGET_S):
    """Poll ``probe()`` until it returns something truthy; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2.0)


def _tagged(rgt, key: str, value: str) -> dict[str, dict[str, str]]:
    """Every ARN the Tagging API lists under ``key=value``, with its tags."""
    found = {}
    pages = rgt.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": key, "Values": [value]}]
    )
    for page in pages:
        for item in page["ResourceTagMappingList"]:
            found[item["ResourceARN"]] = {t["Key"]: t["Value"] for t in item["Tags"]}
    return found


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A tag MQ writes on a configuration is listed by the Resource Groups Tagging API, and a tag
    the Tagging API adds or removes on that configuration is what MQ's ListTags then returns.
    """
    mq = ctx.client("mq")
    rgt = ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-mqtag-")
    marker = "sim2real-probe"

    created = mq.create_configuration(
        Name=name,
        EngineType="ACTIVEMQ",
        Tags={"sim2real": name, marker: name},
    )
    config_id = created["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda cid=config_id: mq.delete_configuration(ConfigurationId=cid),
            "NotFoundException",
        )
    )
    assert re.fullmatch(
        r"c-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", config_id
    ), f"configuration Id {config_id!r} is not c- followed by a UUID"
    arn = created["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:mq:{re.escape(ctx.region)}:{ctx.account}:configuration:{re.escape(config_id)}",
        arn,
    ), f"configuration ARN has an unexpected form: {arn!r}"

    listed = _until(
        lambda: _tagged(rgt, marker, name).get(arn), "the Tagging API to list the configuration"
    )
    assert listed == {"sim2real": name, marker: name}, (
        f"Tagging API lists tags {listed!r} for the configuration, expected the two MQ wrote"
    )

    tag_out = rgt.tag_resources(ResourceARNList=[arn], Tags={"stage": "blue"})
    assert tag_out["FailedResourcesMap"] == {}, (
        f"TagResources reported failures: {tag_out['FailedResourcesMap']!r}"
    )
    want = {"sim2real": name, marker: name, "stage": "blue"}
    got = _until(
        lambda: (t if (t := mq.list_tags(ResourceArn=arn)["Tags"]) == want else None),
        f"MQ ListTags to return {want!r}",
    )
    assert got == want, f"MQ ListTags returned {got!r}"

    untag_out = rgt.untag_resources(ResourceARNList=[arn], TagKeys=[marker])
    assert untag_out["FailedResourcesMap"] == {}, (
        f"UntagResources reported failures: {untag_out['FailedResourcesMap']!r}"
    )
    want = {"sim2real": name, "stage": "blue"}
    got = _until(
        lambda: (t if (t := mq.list_tags(ResourceArn=arn)["Tags"]) == want else None),
        f"MQ ListTags to drop {marker!r}",
    )
    assert got == want, f"MQ ListTags returned {got!r} after the Tagging API removed {marker!r}"

    _until(
        lambda: arn not in _tagged(rgt, marker, name),
        "the Tagging API to stop listing the configuration under the removed tag",
    )
    still = _until(
        lambda: _tagged(rgt, "stage", "blue").get(arn),
        "the Tagging API to list the configuration under the tag it added",
    )
    assert still == want, f"Tagging API lists {still!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
