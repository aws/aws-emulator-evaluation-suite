"""network-analyzer-configuration-listed-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-analyzer-configuration-listed-until-deleted"
GROUP = "network-analyzer"
SERVICES = ["iotwireless"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _configurations(iw) -> list[dict]:
    """Every network analyzer configuration, read one entry per page."""
    found, token = [], None
    for _ in range(100):
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = iw.list_network_analyzer_configurations(**kwargs)
        found.extend(page["NetworkAnalyzerConfigurationList"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListNetworkAnalyzerConfigurations kept returning a NextToken after 100 pages")


def _until(ctx, what: str, probe, cap_s: float = 60.0):
    """Poll ``probe`` until it returns something truthy, within the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListNetworkAnalyzerConfigurations lists two created configurations by name and ARN across
    pages, and drops the deleted one while the other stays listed.
    """
    iw = ctx.client("iotwireless")
    kept_name = ctx.unique_name("sim2real-na-keep-")
    gone_name = ctx.unique_name("sim2real-na-drop-")
    arns = {}
    for name, level in ((kept_name, "INFO"), (gone_name, "ERROR")):
        made = iw.create_network_analyzer_configuration(
            Name=name,
            Description="trace configuration with no resources",
            TraceContent={"WirelessDeviceFrameInfo": "DISABLED", "LogLevel": level},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: iw.delete_network_analyzer_configuration(ConfigurationName=n),
                "ResourceNotFoundException",
            )
        )
        assert made["Name"] == name, f"create echoed Name {made['Name']!r}, expected {name!r}"
        shape = (
            rf"arn:aws[a-z-]*:iotwireless:{re.escape(ctx.region)}:{ctx.account}"
            rf":NetworkAnalyzerConfiguration/{re.escape(name)}"
        )
        assert re.fullmatch(shape, made["Arn"]), (
            "create returned an Arn not of the form ...:NetworkAnalyzerConfiguration/<name>"
        )
        arns[name] = made["Arn"]

    def both_listed():
        listed = {c["Name"]: c.get("Arn") for c in _configurations(iw)}
        return {n: listed[n] for n in arns if n in listed} if set(arns) <= set(listed) else None

    listed = _until(ctx, "both configurations appearing in the listing", both_listed)
    assert listed == arns, "the listing pairs a created configuration name with a different Arn"
    first = iw.list_network_analyzer_configurations(MaxResults=1)
    assert len(first["NetworkAnalyzerConfigurationList"]) == 1, (
        f"a MaxResults=1 page held {len(first['NetworkAnalyzerConfigurationList'])} entries"
    )
    assert first.get("NextToken"), "a MaxResults=1 page over two configurations returned no NextToken"

    read = iw.get_network_analyzer_configuration(ConfigurationName=gone_name)
    assert read["TraceContent"]["LogLevel"] == "ERROR", (
        f"GetNetworkAnalyzerConfiguration LogLevel is {read['TraceContent'].get('LogLevel')!r}"
    )

    iw.delete_network_analyzer_configuration(ConfigurationName=gone_name)

    def only_kept():
        names = {c["Name"] for c in _configurations(iw)}
        return kept_name in names and gone_name not in names

    _until(ctx, "the deleted configuration leaving the listing while the other stays", only_kept)
    try:
        iw.get_network_analyzer_configuration(ConfigurationName=gone_name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("the deleted configuration can still be read")
    assert got == ("ResourceNotFoundException", f"Configuration {gone_name} is not exist"), (
        f"reading the deleted configuration gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
