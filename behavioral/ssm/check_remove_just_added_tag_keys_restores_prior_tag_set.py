"""remove-just-added-tag-keys-restores-prior-tag-set."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-just-added-tag-keys-restores-prior-tag-set"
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


def _listed(ssm, name: str) -> dict[str, str]:
    rows = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {row["Key"]: row["Value"] for row in rows}


def _until(read, want, what: str):
    """``read()`` once it equals ``want``, polled with backoff; raises quoting the last answer."""
    got = None
    for attempt in range(_POLL_ATTEMPTS):
        got = read()
        if got == want:
            return got
        time.sleep(min(2**attempt * 0.5, 8))
    raise AssertionError(f"{what} never became {want!r}; last read {got!r}")


def _tagged_names(ssm, key: str) -> set[str]:
    pages = ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": f"tag:{key}"}]
    )
    return {p["Name"] for page in pages for p in page["Parameters"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Removing exactly the keys just added returns the listed tag set to what it was before, and a
    removed key re-added later carries only its new value; the parameter's history stays at one.
    """
    ssm = ctx.client("ssm")
    name = f"/{ctx.unique_name('sim2real-tagrestore-')}/flag"

    original = {"sim2real": CHECK, "tier": "gold", "cost-centre": "4410"}
    ssm.put_parameter(
        Name=name,
        Value="enabled",
        Type="String",
        Tags=[{"Key": k, "Value": v} for k, v in original.items()],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    before = _until(lambda: _listed(ssm, name), original, "the create-time tags")

    added = {"release": "r7", "reviewer": "Richard Roe"}
    ssm.add_tags_to_resource(
        ResourceType="Parameter",
        ResourceId=name,
        Tags=[{"Key": k, "Value": v} for k, v in added.items()],
    )
    _until(lambda: _listed(ssm, name), {**before, **added}, "the tags after adding two keys")
    _until(lambda: name in _tagged_names(ssm, "release"), True, "a tag-key filter on release")

    ssm.remove_tags_from_resource(ResourceType="Parameter", ResourceId=name, TagKeys=list(added))
    restored = _until(lambda: _listed(ssm, name), before, "the tags after removing them")
    assert sorted(restored) == sorted(before), (
        f"listed keys {sorted(restored)!r} differ from the prior set {sorted(before)!r}"
    )
    _until(lambda: name in _tagged_names(ssm, "release"), False, "a tag-key filter on release")

    ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name, Tags=[{"Key": "release", "Value": "r8"}]
    )
    relisted = _until(
        lambda: _listed(ssm, name), {**before, "release": "r8"}, "the tags after re-adding release"
    )
    assert "reviewer" not in relisted, f"the removed key reviewer came back: {relisted!r}"

    history = [
        h
        for page in ssm.get_paginator("get_parameter_history").paginate(Name=name)
        for h in page["Parameters"]
    ]
    versions = [h["Version"] for h in history]
    assert versions == [1], f"tag changes left parameter history versions {versions!r}, expected [1]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
