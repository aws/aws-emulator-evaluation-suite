"""list-available-module-versions-lists-documented-version."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "list-available-module-versions-lists-documented-version"
GROUP = "discovery"
SERVICES = ["rtbfabric"]

_DOCUMENTED = {
    "module-rateLimiter": "1.0.0",
    "module-noBid": "1.0.0",
    "module-openrtbAttributeFilter": "2.0.0",
}


def _versions(rtb, module_id: str, **kwargs) -> list[dict]:
    """Every version ListAvailableModuleVersions lists for ``kwargs``, following nextToken."""
    found: list[dict] = []
    token = None
    for _ in range(25):
        call = {"moduleId": module_id, **kwargs}
        if token:
            call["nextToken"] = token
        resp = rtb.list_available_module_versions(**call)
        assert resp["moduleId"] == module_id, (
            f"ListAvailableModuleVersions for {module_id} echoed moduleId {resp['moduleId']!r}"
        )
        found.extend(resp["versions"])
        token = resp.get("nextToken")
        if not token:
            return found
    raise AssertionError(f"{module_id}: versions still had a nextToken after 25 pages")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAvailableModuleVersions lists each built-in module's documented version as ACTIVE or
    DEPRECATED under the module ARN; an ACTIVE filter lists the same ACTIVE versions and a
    DEPRECATED or CREATING filter lists none of them.

    Reference: https://docs.aws.amazon.com/rtb-fabric/latest/api/API_ListAvailableModuleVersions.html
    """
    rtb = ctx.client("rtbfabric")
    modules = {
        m["moduleId"]: m["moduleArn"]
        for m in rtb.list_available_modules(subscriptionType="AWS_BUILT_IN")["modules"]
    }
    missing = sorted(set(_DOCUMENTED) - set(modules))
    assert not missing, f"documented built-in modules absent from the listing: {missing!r}"

    for module_id, version in _DOCUMENTED.items():
        assert re.fullmatch(r"arn:aws[a-z-]*:rtbfabric:[a-z0-9-]+::modules/.+", modules[module_id]), (
            f"{module_id}: module ARN {modules[module_id]!r} breaks the ARN pattern"
        )
        listed = _versions(rtb, module_id)
        names = [v["version"] for v in listed]
        assert version in names, f"{module_id}: documented version {version} not in {names!r}"
        for entry in listed:
            assert entry["status"] in ("ACTIVE", "DEPRECATED"), (
                f"{module_id} {entry['version']}: listed with status {entry['status']!r}"
            )
            expected_arn = f"{modules[module_id]}/versions/{entry['version']}"
            assert entry["moduleVersionArn"] == expected_arn, (
                f"{module_id} {entry['version']}: ARN {entry['moduleVersionArn']!r}, "
                f"expected {expected_arn!r}"
            )

        for status in ("ACTIVE", "DEPRECATED", "CREATING"):
            filtered = [v["version"] for v in _versions(rtb, module_id, status=status)]
            want = [v["version"] for v in listed if v["status"] == status]
            assert sorted(filtered) == sorted(want), (
                f"{module_id}: status={status} listed {filtered!r}, expected {want!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
