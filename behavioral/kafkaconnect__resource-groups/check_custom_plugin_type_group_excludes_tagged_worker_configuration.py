"""custom-plugin-type-group-excludes-tagged-worker-configuration."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-plugin-type-group-excludes-tagged-worker-configuration"
GROUP = "cross-service"
SERVICES = ["kafkaconnect", "resource-groups"]

_WC_TYPE = "AWS::KafkaConnect::WorkerConfiguration"
_PLUGIN_TYPE = "AWS::KafkaConnect::CustomPlugin"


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


def _arns_in(rg, group: str) -> list[str]:
    """Every resource ARN the group's query resolves, all pages read."""
    arns: list[str] = []
    for page in rg.get_paginator("list_group_resources").paginate(Group=group):
        errors = page.get("QueryErrors") or []
        assert errors == [], f"the query of {group!r} reported errors: {errors!r}"
        arns.extend(item["Identifier"]["ResourceArn"] for item in page["Resources"])
    return arns


def _tag_query(resource_type: str, key: str, value: str) -> dict:
    """A TAG_FILTERS_1_0 query for one resource type and one tag key and value."""
    body = {"ResourceTypeFilters": [resource_type], "TagFilters": [{"Key": key, "Values": [value]}]}
    return {"Type": "TAG_FILTERS_1_0", "Query": json.dumps(body)}


def _first_seen(ctx, read, budget_s: float = 300.0):
    """``(seconds, value)`` once ``read()`` first returns something non-empty."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    cap = max(5.0, min(budget_s, left - 120.0))
    start = time.monotonic()
    while True:
        value = read()
        if value:
            return time.monotonic() - start, value
        if time.monotonic() - start > cap:
            raise AssertionError(f"nothing was observed within {cap:.0f}s")
        time.sleep(1.0)


def _collect_over(read, latency_s: float) -> list:
    """Everything ``read()`` returns over ``max(10 s, 3 * latency_s)``."""
    end = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(read())
        if time.monotonic() >= end:
            return seen
        time.sleep(1.0)


@tags("axis:negative-delivery", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag query restricted to MSK Connect custom plugins never resolves a worker configuration
    carrying the matching tag, while a twin query for worker configurations does; retyping it admits it.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    kc = ctx.client("kafkaconnect")
    rg = ctx.client("resource-groups")
    tag_key = "sim2real-xsvc-pick"
    marker = ctx.unique_name("sim2real-xsvc-val-")

    props = (
        "key.converter=org.apache.kafka.connect.json.JsonConverter\n"
        "value.converter=org.apache.kafka.connect.json.JsonConverter\n"
    )
    wc_name = ctx.unique_name("sim2real-xsvc-wcfg-")
    wc = kc.create_worker_configuration(
        name=wc_name,
        propertiesFileContent=base64.b64encode(props.encode()).decode(),
        tags={"sim2real": CHECK, tag_key: marker},
    )
    wc_arn = wc["workerConfigurationArn"]
    ctx.on_cleanup(_teardown(
        lambda a=wc_arn: kc.delete_worker_configuration(workerConfigurationArn=a),
        "NotFoundException",
    ))
    wc_shape = (
        rf"arn:aws:kafkaconnect:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":worker-configuration/{re.escape(wc_name)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:-\d+)?"
    )
    assert re.fullmatch(wc_shape, wc_arn), f"the created worker configuration's ARN is off the shape: {wc_arn!r}"

    plugin_group = ctx.unique_name("sim2real-xsvc-plugins-")
    rg.create_group(
        Name=plugin_group,
        ResourceQuery=_tag_query(_PLUGIN_TYPE, tag_key, marker),
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=plugin_group: rg.delete_group(Group=g), "NotFoundException"))

    twin_group = ctx.unique_name("sim2real-xsvc-workercfg-")
    rg.create_group(
        Name=twin_group,
        ResourceQuery=_tag_query(_WC_TYPE, tag_key, marker),
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=twin_group: rg.delete_group(Group=g), "NotFoundException"))

    latency, twin_arns = _first_seen(ctx, lambda: _arns_in(rg, twin_group))
    assert set(twin_arns) == {wc_arn}, (
        f"the worker-configuration query resolved {len(twin_arns)} ARN(s), expected only the tagged one"
    )

    leaked = _collect_over(lambda: _arns_in(rg, plugin_group), latency)
    assert leaked == [], (
        f"the custom-plugin query resolved {len(leaked)} resource(s), "
        f"the worker configuration among them: {wc_arn in leaked!r}"
    )

    rg.update_group_query(Group=plugin_group, ResourceQuery=_tag_query(_WC_TYPE, tag_key, marker))
    _, stored = _first_seen(ctx, lambda: [
        q for q in [rg.get_group_query(Group=plugin_group)["GroupQuery"]["ResourceQuery"]]
        if json.loads(q["Query"])["ResourceTypeFilters"] == [_WC_TYPE]
    ])
    assert json.loads(stored[0]["Query"])["TagFilters"] == [{"Key": tag_key, "Values": [marker]}], (
        f"the stored query after the update was {stored[0]!r}"
    )
    _, retyped = _first_seen(ctx, lambda: _arns_in(rg, plugin_group))
    assert set(retyped) == {wc_arn}, (
        f"after retyping, the query resolved {len(retyped)} ARN(s), expected only the tagged one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
