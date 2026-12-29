"""col-collector-config-recorder-removed-with-collector."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "col-collector-config-recorder-removed-with-collector"
GROUP = "state-machine"
SERVICES = ["continuum"]

# Deletion is asynchronous: the collector reads PENDING_DELETION, then not found.
_DELETE_S = 300.0


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A collector keeps an AWS Config recorder that the Continuum service principal owns, listed by
    AWS Config while the collector exists; once DeleteCollector completes, the collector reads as not
    found and AWS Config no longer lists that recorder.
    """
    continuum = ctx.client("continuum")
    config = ctx.client("config")

    created = continuum.create_collector(type="AWS_COLLECTOR")
    collector_id = created["collectorId"]
    ctx.on_cleanup(lambda: _delete_collector(ctx, continuum, collector_id))
    assert re.fullmatch(r"[0-9a-f]{32}", collector_id), (
        f"CreateCollector returned collectorId {collector_id!r}, not 32 hex characters"
    )
    assert created["status"] == "ACTIVE", f"CreateCollector answered status {created['status']!r}"

    got = continuum.get_collector(collectorId=collector_id)
    recorder_arn = got["configRecorderArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:config:{re.escape(ctx.region)}:{ctx.account}:configuration-recorder/"
        r"AWSConfigurationRecorderForAWSContinuum/[a-z0-9]+",
        recorder_arn,
    ), f"GetCollector named configRecorderArn {recorder_arn!r}"

    listed = _recorder(config, recorder_arn)
    assert listed is not None, f"AWS Config does not list the collector's recorder {recorder_arn!r}"
    assert (listed["name"], listed.get("servicePrincipal"), listed.get("recordingScope")) == (
        "AWSConfigurationRecorderForAWSContinuum",
        "continuum.amazonaws.com",
        "INTERNAL",
    ), f"AWS Config lists the collector's recorder as {listed!r}"

    continuum.delete_collector(collectorId=collector_id)
    got = _until_gone(ctx, continuum, collector_id)
    assert got == (
        "ResourceNotFoundException",
        f"No Collector '{collector_id}' exists for this account.",
    ), f"GetCollector after the delete answered {got!r}"

    deadline = time.monotonic() + _budget_s(ctx, _DELETE_S)
    while True:
        if _recorder(config, recorder_arn) is None:
            break
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError("the run budget ended while the recorder was still listed")
            raise AssertionError(
                f"AWS Config still lists {recorder_arn!r} {_DELETE_S:.0f} s after the collector was gone"
            )
        time.sleep(2.0)


def _recorder(config, arn: str):
    """AWS Config's summary of the recorder ``arn``, or None when it is not listed."""
    kwargs: dict = {}
    while True:
        page = config.list_configuration_recorders(**kwargs)
        for summary in page["ConfigurationRecorderSummaries"]:
            if summary["arn"] == arn:
                return summary
        if not page.get("NextToken"):
            return None
        kwargs["NextToken"] = page["NextToken"]


def _until_gone(ctx, continuum, collector_id: str):
    """GetCollector's ``(code, message)`` once the deleted collector no longer reads."""
    deadline = time.monotonic() + _budget_s(ctx, _DELETE_S)
    while True:
        try:
            got = continuum.get_collector(collectorId=collector_id)
        except ClientError as exc:
            return (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got["status"] == "PENDING_DELETION", (
            f"a deleted collector read status {got['status']!r}"
        )
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError("the run budget ended while the collector was still deleting")
            raise AssertionError(f"the collector still read {got['status']!r} after {_DELETE_S:.0f} s")
        time.sleep(2.0)


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _delete_collector(ctx, continuum, collector_id: str) -> None:
    """Delete the collector and wait until it no longer reads; an already deleted one is fine."""
    try:
        continuum.delete_collector(collectorId=collector_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _budget_s(ctx, _DELETE_S)
    while True:
        try:
            continuum.get_collector(collectorId=collector_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise TimeoutError(f"collector {collector_id} still reads after its delete")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
