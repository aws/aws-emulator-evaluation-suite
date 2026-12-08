"""autotune-maintenance-schedules-limit-101-rejected-100-stored."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'autotune-maintenance-schedules-limit-101-rejected-100-stored'
GROUP = 'limits'
SERVICES = ['es']

_VERSION = "7.10"
_CLUSTER = {"InstanceType": "t3.small.elasticsearch", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_LIMIT = 100
_CREATE_BUDGET_S = 1700
_OVER_MESSAGE = (
    "1 validation error detected: Value '<list>' at 'autoTuneOptions.maintenanceSchedules' "
    "failed to satisfy constraint: Member must have length less than or equal to 100"
)


def _schedules(count: int) -> list[dict]:
    """``count`` one-hour, one-time windows on distinct future days."""
    base = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=3, minute=0, second=0, microsecond=0
    ) + datetime.timedelta(days=2)
    return [
        {"StartAt": base + datetime.timedelta(days=i), "Duration": {"Value": 1, "Unit": "HOURS"}}
        for i in range(count)
    ]


def _create(es, name: str, schedules: list[dict]) -> dict:
    return es.create_elasticsearch_domain(
        DomainName=name,
        ElasticsearchVersion=_VERSION,
        ElasticsearchClusterConfig=dict(_CLUSTER),
        EBSOptions=dict(_EBS),
        AutoTuneOptions={"DesiredState": "DISABLED", "MaintenanceSchedules": schedules},
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_domain(es, name: str) -> None:
    try:
        es.delete_elasticsearch_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    status = es.describe_elasticsearch_domain(DomainName=name)["DomainStatus"]
    if status.get("Deleted") is not True:
        raise AssertionError(f"domain {name} not marked deleted after delete: {status.get('Deleted')!r}")


def _wait_settled(ctx, es, name: str) -> dict:
    """Poll until the domain stops processing, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget_s = _CREATE_BUDGET_S if left is None else min(_CREATE_BUDGET_S, left - 120)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        status = es.describe_elasticsearch_domain(DomainName=name)["DomainStatus"]
        if status.get("Processing") is False and status.get("Created") is True:
            return status
        if time.monotonic() + delay > deadline:
            raise AssertionError(
                f"domain still processing after {budget_s:.0f}s: "
                f"Processing={status.get('Processing')!r} Created={status.get('Created')!r}"
            )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A domain create carrying 101 Auto-Tune maintenance schedules is refused by the list bound,
    while the same create with exactly 100 succeeds and the domain config stores all 100.
    """
    es = ctx.client("es")
    over_name = ctx.unique_name("sim2real-at-")
    ok_name = ctx.unique_name("sim2real-at-")
    # One list for every request and the expected values, so no run straddles a date change.
    over_schedules = _schedules(_LIMIT + 1)
    ok_schedules = over_schedules[:_LIMIT]

    code, raw = _refusal(lambda: _create(es, over_name, over_schedules))
    # Registered after the refusal so a wrongly accepted create is still deleted.
    ctx.on_cleanup(lambda: _delete_domain(es, over_name))
    # The echoed value renders each schedule with run-specific timestamps, so it is masked.
    message = re.sub(r"Value '\[.*\]' at", "Value '<list>' at", raw, count=1, flags=re.S)
    assert code == "ValidationException", f"101 schedules refused with {code!r}: {message!r}"
    assert message == _OVER_MESSAGE, f"101 schedules refusal message was {message!r}"

    created = _create(es, ok_name, ok_schedules)["DomainStatus"]
    ctx.on_cleanup(lambda: _delete_domain(es, ok_name))
    assert created["DomainName"] == ok_name, f"create echoed name {created['DomainName']!r}"
    assert created["ARN"] == f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{ok_name}", (
        f"create returned an ARN of unexpected form for {ok_name}"
    )

    _wait_settled(ctx, es, ok_name)
    options = es.describe_elasticsearch_domain_config(DomainName=ok_name)[
        "DomainConfig"]["AutoTuneOptions"]["Options"]
    stored = options.get("MaintenanceSchedules", [])
    assert options.get("DesiredState") == "DISABLED", (
        f"stored Auto-Tune desired state {options.get('DesiredState')!r}, expected 'DISABLED'"
    )
    assert len(stored) == _LIMIT, f"config stores {len(stored)} schedules, expected {_LIMIT}"
    utc = datetime.timezone.utc
    expected_days = sorted(s["StartAt"].astimezone(utc).date() for s in ok_schedules)
    got_days = sorted(s["StartAt"].astimezone(utc).date() for s in stored)
    missing = sorted(set(expected_days) - set(got_days))
    assert got_days == expected_days, (
        f"stored window days differ from the requested ones: {len(missing)} requested day(s) "
        f"missing, first missing {missing[:1]!r}, stored range {got_days[:1]!r}..{got_days[-1:]!r}"
    )
    assert all(s["Duration"] == {"Value": 1, "Unit": "HOURS"} for s in stored), (
        f"stored durations differ from the requested one hour: {[s['Duration'] for s in stored][:3]!r}"
    )

    code, message = _refusal(lambda: es.describe_elasticsearch_domain(DomainName=over_name))
    assert code == "ResourceNotFoundException", (
        f"the refused 101-schedule create left a readable domain or answered {code!r}: {message!r}"
    )
    assert message == f"Domain not found: {over_name}", f"not-found message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
