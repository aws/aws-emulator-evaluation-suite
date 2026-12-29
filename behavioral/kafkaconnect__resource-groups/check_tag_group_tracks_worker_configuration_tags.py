"""tag-group-tracks-worker-configuration-tags."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-group-tracks-worker-configuration-tags"
GROUP = "cross-service"
SERVICES = ["kafkaconnect", "resource-groups"]

_WC_TYPE = "AWS::KafkaConnect::WorkerConfiguration"
_PROPERTIES = (
    "key.converter=org.apache.kafka.connect.storage.StringConverter\n"
    "value.converter=org.apache.kafka.connect.storage.StringConverter\n"
)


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


def _group_members(rg, group: str) -> dict[str, str]:
    """ARN -> resource type for every resource the group's query resolves, all pages read."""
    found: dict[str, str] = {}
    for page in rg.get_paginator("list_group_resources").paginate(Group=group):
        errors = page.get("QueryErrors") or []
        assert errors == [], f"the group query reported errors: {errors!r}"
        for item in page["Resources"]:
            ident = item["Identifier"]
            found[ident["ResourceArn"]] = ident["ResourceType"]
    return found


def _poll(ctx, read, done, what: str, budget_s: float = 300.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 90.0))
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last read was {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _new_worker_config(kc, ctx, name: str, labels: dict[str, str]) -> str:
    """Create a worker configuration, register its delete and return its ARN."""
    resp = kc.create_worker_configuration(
        name=name,
        description="sim2real worker configuration for a tag query",
        propertiesFileContent=base64.b64encode(_PROPERTIES.encode()).decode(),
        tags=labels,
    )
    arn = resp["workerConfigurationArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: kc.delete_worker_configuration(workerConfigurationArn=a),
        "NotFoundException",
    ))
    shape = (
        rf"arn:aws:kafkaconnect:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":worker-configuration/{re.escape(name)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:-\d+)?"
    )
    assert re.fullmatch(shape, arn), f"CreateWorkerConfiguration returned an ARN off the shape: {arn!r}"
    return arn


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tag-query group scoped to MSK Connect worker configurations lists the one carrying its tag,
    under the ARN MSK Connect returned, and drops it once MSK Connect removes that tag.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    kc = ctx.client("kafkaconnect")
    rg = ctx.client("resource-groups")
    marker = ctx.unique_name("sim2real-xsvc-mark-")
    tag_key = "sim2real-xsvc-member"

    tagged_arn = _new_worker_config(
        kc, ctx, ctx.unique_name("sim2real-xsvc-wc-in-"),
        {"sim2real": CHECK, tag_key: marker},
    )
    other_arn = _new_worker_config(
        kc, ctx, ctx.unique_name("sim2real-xsvc-wc-out-"),
        {"sim2real": CHECK, tag_key: marker + "-other"},
    )

    group = ctx.unique_name("sim2real-xsvc-rg-")
    query = (
        '{"ResourceTypeFilters":["' + _WC_TYPE + '"],'
        '"TagFilters":[{"Key":"' + tag_key + '","Values":["' + marker + '"]}]}'
    )
    rg.create_group(
        Name=group,
        Description="sim2real group of tagged worker configurations",
        ResourceQuery={"Type": "TAG_FILTERS_1_0", "Query": query},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=group: rg.delete_group(Group=g), "NotFoundException"))

    started = time.monotonic()
    members = _poll(
        ctx, lambda: _group_members(rg, group), lambda m: tagged_arn in m,
        "the tagged worker configuration appearing in the group",
    )
    latency = time.monotonic() - started
    assert members[tagged_arn] == _WC_TYPE, (
        f"the worker configuration was listed as {members[tagged_arn]!r}, expected {_WC_TYPE!r}"
    )
    settle_end = time.monotonic() + max(10.0, 3.0 * latency)
    while True:
        assert other_arn not in members, (
            f"a worker configuration whose tag value differs was listed too: {sorted(members)!r}"
        )
        if time.monotonic() >= settle_end:
            break
        time.sleep(2.0)
        members = _group_members(rg, group)

    kc.untag_resource(resourceArn=tagged_arn, tagKeys=[tag_key])
    _poll(
        ctx, lambda: kc.list_tags_for_resource(resourceArn=tagged_arn)["tags"],
        lambda t: t == {"sim2real": CHECK}, "MSK Connect reporting only the remaining tag",
    )

    after = _poll(
        ctx, lambda: _group_members(rg, group), lambda m: tagged_arn not in m,
        "the untagged worker configuration leaving the group",
    )
    assert after == {}, f"the group still resolved resources after the untag: {after!r}"

    still = kc.describe_worker_configuration(workerConfigurationArn=tagged_arn)
    assert still["workerConfigurationArn"] == tagged_arn, (
        f"describe returned a different ARN shape: {still['workerConfigurationArn'][:20]!r}..."
    )
    assert still["workerConfigurationState"] == "ACTIVE", (
        f"the worker configuration left the group but its state is {still['workerConfigurationState']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
