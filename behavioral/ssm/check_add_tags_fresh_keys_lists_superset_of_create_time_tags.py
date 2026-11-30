"""add-tags-fresh-keys-lists-superset-of-create-time-tags."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-fresh-keys-lists-superset-of-create-time-tags"
GROUP = "tagging"
SERVICES = ["ssm"]

#: Bounds a read-after-write poll only; a consistent target answers on the first read.
_POLL_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(ssm, name: str) -> dict[str, str]:
    rows = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {row["Key"]: row["Value"] for row in rows}


def _poll_tags(ssm, name: str, want: dict[str, str]) -> dict[str, str]:
    """The parameter's tag map once it equals ``want``; raises with the last map otherwise."""
    seen: dict[str, str] = {}
    for attempt in range(_POLL_ATTEMPTS):
        seen = _tag_map(ssm, name)
        if seen == want:
            return seen
        time.sleep(min(2**attempt * 0.5, 8))
    raise AssertionError(f"tags on {name!r} never became {want!r}; last read {seen!r}")


def _names_with_tag(ssm, key: str, value: str) -> set[str]:
    pages = ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": f"tag:{key}", "Values": [value]}]
    )
    return {p["Name"] for page in pages for p in page["Parameters"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tagging a parameter with fresh keys adds them beside its create-time tags, each with its
    exact value (empty, boundary-length and punctuated values included), and leaves its version.
    """
    ssm = ctx.client("ssm")
    name = f"/{ctx.unique_name('sim2real-tagsup-')}/endpoint"

    created = {"sim2real": CHECK, "stage": "blue"}
    ssm.put_parameter(
        Name=name,
        Value="https://example.com/api",
        Type="String",
        Tags=[{"Key": k, "Value": v} for k, v in created.items()],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    before = _poll_tags(ssm, name, created)

    long_key = "k" * 128
    fresh = {
        "owner": "Mary Major",
        "route": "team:alpha/beta=1+2-3@x_y.z",
        "empty": "",
        long_key: "v" * 256,
    }
    assert not set(fresh) & set(before), f"fresh keys {sorted(fresh)!r} overlap {sorted(before)!r}"
    ssm.add_tags_to_resource(
        ResourceType="Parameter",
        ResourceId=name,
        Tags=[{"Key": k, "Value": v} for k, v in fresh.items()],
    )

    after = _poll_tags(ssm, name, {**before, **fresh})
    kept = {k: after.get(k) for k in before}
    assert kept == before, f"create-time tags changed to {kept!r}, expected {before!r}"
    assert len(after) == len(before) + len(fresh), (
        f"{len(after)} tags listed, expected {len(before)} create-time plus {len(fresh)} fresh"
    )
    assert after[long_key] == "v" * 256, (
        f"the 128-character key's value came back {len(after[long_key])} characters long"
    )
    assert after["empty"] == "", f"the empty-valued tag reads back as {after['empty']!r}"

    version = ssm.get_parameter(Name=name)["Parameter"]["Version"]
    assert version == 1, f"tagging moved the parameter to version {version!r}, expected 1"

    found: set[str] = set()
    for attempt in range(_POLL_ATTEMPTS):
        found = _names_with_tag(ssm, "route", fresh["route"])
        if name in found:
            break
        time.sleep(min(2**attempt * 0.5, 8))
    assert name in found, (
        f"DescribeParameters filtered on the new tag found {len(found)} parameter(s), not this one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
