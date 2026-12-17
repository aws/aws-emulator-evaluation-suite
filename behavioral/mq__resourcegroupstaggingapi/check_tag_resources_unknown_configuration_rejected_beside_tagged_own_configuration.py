"""tag-resources-unknown-configuration-rejected-beside-tagged-own-configuration."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-unknown-configuration-rejected-beside-tagged-own-configuration"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _listed(rgt, key: str, value: str) -> set[str]:
    arns = set()
    pages = rgt.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": key, "Values": [value]}]
    )
    for page in pages:
        arns |= {item["ResourceARN"] for item in page["ResourceTagMappingList"]}
    return arns


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """TagResources naming an MQ configuration that was never created reports that ARN in
    FailedResourcesMap while the caller's own configuration in the same request is tagged.
    """
    mq = ctx.client("mq")
    rgt = ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-mqtagx-")

    created = mq.create_configuration(Name=name, EngineType="ACTIVEMQ", Tags={"sim2real": name})
    config_id = created["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda cid=config_id: mq.delete_configuration(ConfigurationId=cid),
            "NotFoundException",
        )
    )
    own = created["Arn"]
    prefix = f"arn:{own.split(':')[1]}:mq:{ctx.region}:{ctx.account}:configuration:"
    assert re.fullmatch(re.escape(prefix) + r"c-[0-9a-z-]+", own) and own == prefix + config_id, (
        f"configuration ARN has an unexpected form: {own!r}"
    )
    missing = prefix + f"c-{uuid.uuid4()}"

    out = rgt.tag_resources(ResourceARNList=[own, missing], Tags={"batch": name})
    failed = out["FailedResourcesMap"]
    assert set(failed) == {missing}, f"FailedResourcesMap keys {sorted(failed)!r}, expected the unknown ARN only"
    entry = failed[missing]
    got = (entry.get("StatusCode"), entry.get("ErrorCode"), entry.get("ErrorMessage"))
    assert got == (404, "NotFoundException", "Resource was not found"), f"failure entry {entry!r}"

    tags_now = _until(
        lambda: (t if (t := mq.list_tags(ResourceArn=own)["Tags"]).get("batch") == name else None),
        "MQ ListTags to show the tag on the configuration that exists",
    )
    assert tags_now == {"sim2real": name, "batch": name}, f"MQ ListTags returned {tags_now!r}"

    _until(lambda: own in _listed(rgt, "batch", name), "the Tagging API to list the tagged ARN")
    listed = _listed(rgt, "batch", name)
    assert missing not in listed, f"the Tagging API lists the never-created ARN under the tag: {listed!r}"

    code, message = _refusal(lambda: mq.list_tags(ResourceArn=missing))
    assert (code, message) == ("NotFoundException", "Resource was not found"), (
        f"MQ ListTags on the never-created configuration gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
