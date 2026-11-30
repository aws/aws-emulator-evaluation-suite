"""history-of-a-never-allocated-static-ip-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "history-of-a-never-allocated-static-ip-rejected"
GROUP = "observability"
SERVICES = ["config", "lightsail"]

# Config records a change of a supported type within minutes.
_CONFIG_RECORD_BUDGET_S = 900.0
_PAUSE_S = 2.0
_TYPE = "AWS::Lightsail::StaticIp"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _release(ls, name: str) -> None:
    """Release the static IP; one already released is gone, not a failure."""
    try:
        ls.release_static_ip(staticIpName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _resource_ids(cfg, name: str) -> list[str]:
    """Config's resource ids for static IPs named ``name``, deleted ones included."""
    try:
        found = cfg.list_discovered_resources(
            resourceType=_TYPE, resourceName=name, includeDeletedResources=True
        )["resourceIdentifiers"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
        return []
    return [r["resourceId"] for r in found]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "requires:platform-signals")
def run(ctx) -> None:
    """Config refuses the history of a Lightsail static IP it never recorded, while a static IP
    allocated beside it has a readable history: the refusal is about the resource, not the type.
    """
    ls, cfg = ctx.client("lightsail"), ctx.client("config")
    held = ctx.unique_name("sim2real-cfg-held-")
    never = ctx.unique_name("sim2real-cfg-never-")

    ls.allocate_static_ip(staticIpName=held)
    ctx.on_cleanup(lambda: _release(ls, held))
    deadline = time.monotonic() + _CONFIG_RECORD_BUDGET_S
    ids = _resource_ids(cfg, held)
    while not ids:
        assert time.monotonic() < deadline, "Config never recorded the allocated static IP"
        time.sleep(_PAUSE_S)
        ids = _resource_ids(cfg, held)
    items = cfg.get_resource_config_history(resourceType=_TYPE, resourceId=ids[0])
    names = {i["resourceName"] for i in items["configurationItems"]}
    assert names == {held}, f"the allocated static IP's history names {len(names)} resource(s)"

    assert _resource_ids(cfg, never) == [], "Config lists a static IP that was never allocated"
    got = _refusal(lambda: cfg.get_resource_config_history(resourceType=_TYPE, resourceId=never))
    expected = (
        "ResourceNotDiscoveredException",
        f"Resource {never} of resourceType:{_TYPE} is unknown or has not been discovered",
    )
    assert got == expected, f"the history of a never-allocated static IP answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
