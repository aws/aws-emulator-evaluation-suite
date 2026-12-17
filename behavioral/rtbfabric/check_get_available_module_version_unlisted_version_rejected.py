"""get-available-module-version-unlisted-version-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-available-module-version-unlisted-version-rejected"
GROUP = "discovery"
SERVICES = ["rtbfabric"]

def _numbers(version: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in version.split("."))
    return major, minor, patch


def _masked(message: str, **values: str) -> str:
    """``message`` with each run-specific value replaced by ``<name>``, longest value first."""
    for name, value in sorted(values.items(), key=lambda item: -len(item[1])):
        message = message.replace(value, f"<{name}>")
    return message


def _refusal(fn) -> tuple[str, str]:
    """The error code and message ``fn`` raises; an unexpected success raises, naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetAvailableModuleVersion returns a listed version with the listing's ARN, status and
    creation time, and refuses a version above every listed one and an unknown module id with
    ResourceNotFoundException naming each.

    Reference: https://docs.aws.amazon.com/rtb-fabric/latest/api/API_GetAvailableModuleVersion.html
    """
    rtb = ctx.client("rtbfabric")
    built_ins = rtb.list_available_modules(subscriptionType="AWS_BUILT_IN")["modules"]
    assert built_ins, "ListAvailableModules(subscriptionType=AWS_BUILT_IN) returned no modules"
    module_id = sorted(m["moduleId"] for m in built_ins)[0]

    listed = rtb.list_available_module_versions(moduleId=module_id)["versions"]
    assert listed, f"{module_id} lists no versions"
    top = max(listed, key=lambda v: _numbers(v["version"]))

    # Positive control: a listed version, read through the same operation.
    got = rtb.get_available_module_version(moduleId=module_id, version=top["version"])
    for field in ("version", "moduleVersionArn", "status", "createdAt"):
        assert got.get(field) == top[field], (
            f"{module_id} {top['version']}: {field}={got.get(field)!r}, listed {top[field]!r}"
        )
    assert got["moduleId"] == module_id, f"moduleId echoed as {got['moduleId']!r}"
    schema = json.loads(got.get("configurationSchema") or "{}")
    assert isinstance(schema, dict), f"configurationSchema is not a JSON object: {schema!r}"

    major, minor, patch = _numbers(top["version"])
    unlisted = f"{major}.{minor}.{patch + 1}"
    code, message = _refusal(
        lambda: rtb.get_available_module_version(moduleId=module_id, version=unlisted)
    )
    refused = (code, _masked(message, version=unlisted, module=module_id))
    assert refused == ("ResourceNotFoundException", "Version <version> of module <module> not found."), (
        f"version {unlisted} refused with {code!r}: {message!r}"
    )
    after = [v["version"] for v in rtb.list_available_module_versions(moduleId=module_id)["versions"]]
    assert unlisted not in after, f"the refused version {unlisted} now lists: {after!r}"

    absent = "module-" + re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("absent"))[-25:]
    code, message = _refusal(lambda: rtb.get_available_module(moduleId=absent))
    refused = (code, _masked(message, module=absent))
    assert refused == ("ResourceNotFoundException", "Module <module> not found."), (
        f"GetAvailableModule on an unknown id answered {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: rtb.list_available_module_versions(moduleId=absent))
    refused = (code, _masked(message, module=absent))
    assert refused == ("ResourceNotFoundException", "Module <module> not found."), (
        f"ListAvailableModuleVersions on an unknown id answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
