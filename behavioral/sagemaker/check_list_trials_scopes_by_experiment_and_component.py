"""list-trials-scopes-by-experiment-and-component."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-trials-scopes-by-experiment-and-component"
GROUP = "experiments"
SERVICES = ["sagemaker"]

_TRIAL_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:experiment-trial/")
_COMPONENT_ARN = re.compile(
    r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:experiment-trial-component/"
)


def _gone_ok(undo):
    """Run ``undo``; only ResourceNotFound counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _summaries(sm, **filters) -> list[dict]:
    """Every TrialSummary ListTrials returns for ``filters``, following NextToken."""
    out: list[dict] = []
    for page in sm.get_paginator("list_trials").paginate(**filters):
        out.extend(page["TrialSummaries"])
    return out


def _pages_of_one(sm, experiment: str) -> list[list[str]]:
    """Trial names per page of a name-sorted ListTrials at MaxResults=1, following NextToken."""
    pages: list[list[str]] = []
    request = {"ExperimentName": experiment, "SortBy": "Name", "SortOrder": "Ascending",
               "MaxResults": 1}
    for _ in range(8):
        page = sm.list_trials(**request)
        pages.append([r["TrialName"] for r in page["TrialSummaries"]])
        token = page.get("NextToken")
        if not token:
            return pages
        request["NextToken"] = token
    raise AssertionError(f"ListTrials at MaxResults=1 still returned NextToken after {pages!r}")


def _poll(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTrials returns exactly the trials of the named experiment, sorted by name on request,
    narrows to the trials a component is associated with, and drops a trial once it is deleted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListTrials.html
    """
    sm = ctx.client("sagemaker")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, left - 60.0)) if left is not None else 120.0
    tag = [{"Key": "sim2real", "Value": CHECK}]

    experiment = ctx.unique_name("sim2real-lt-exp")
    other_experiment = ctx.unique_name("sim2real-lt-oth")
    sm.create_experiment(ExperimentName=experiment, Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_experiment(ExperimentName=experiment)))
    sm.create_experiment(ExperimentName=other_experiment, Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_experiment(ExperimentName=other_experiment)))

    base = ctx.unique_name("sim2real-lt-trial")
    names = [f"{base}-b", f"{base}-a", f"{base}-c"]
    arns: dict[str, str] = {}
    for name in names:
        arn = sm.create_trial(TrialName=name, ExperimentName=experiment, Tags=tag)["TrialArn"]
        ctx.on_cleanup(_gone_ok(lambda n=name: sm.delete_trial(TrialName=n)))
        assert _TRIAL_ARN.match(arn) and arn.endswith(f"/{name}"), (
            f"CreateTrial returned an ARN of shape {arn!r} for its trial"
        )
        arns[name] = arn
    outsider = f"{base}-x"
    sm.create_trial(TrialName=outsider, ExperimentName=other_experiment, Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_trial(TrialName=outsider)))

    component = ctx.unique_name("sim2real-lt-tc")
    tc_arn = sm.create_trial_component(TrialComponentName=component, Tags=tag)["TrialComponentArn"]
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_trial_component(TrialComponentName=component)))
    assert _COMPONENT_ARN.match(tc_arn), f"CreateTrialComponent returned ARN shape {tc_arn!r}"
    linked = names[1]
    sm.associate_trial_component(TrialComponentName=component, TrialName=linked)
    ctx.on_cleanup(_gone_ok(lambda: sm.disassociate_trial_component(
        TrialComponentName=component, TrialName=linked)))

    by_name = _poll(
        lambda: _summaries(sm, ExperimentName=experiment, SortBy="Name", SortOrder="Ascending"),
        lambda rows: {r["TrialName"] for r in rows} == set(names),
        "ListTrials(ExperimentName) listing the experiment's three trials", budget,
    )
    listed = [r["TrialName"] for r in by_name]
    assert listed == sorted(names), (
        f"SortBy=Name Ascending listed {listed!r}, expected {sorted(names)!r}"
    )
    assert outsider not in listed, "a trial of another experiment was listed under this experiment"
    for row in by_name:
        assert row["TrialArn"] == arns[row["TrialName"]], (
            f"summary for {row['TrialName']!r} carries ARN {row['TrialArn']!r}, not CreateTrial's"
        )
        assert row["DisplayName"] == row["TrialName"], (
            f"a trial created without DisplayName lists DisplayName {row.get('DisplayName')!r}"
        )
        assert row["LastModifiedTime"] >= row["CreationTime"], (
            f"LastModifiedTime {row['LastModifiedTime']!r} precedes "
            f"CreationTime {row['CreationTime']!r}"
        )

    descending = [r["TrialName"] for r in _summaries(
        sm, ExperimentName=experiment, SortBy="Name", SortOrder="Descending")]
    assert descending == sorted(names, reverse=True), (
        f"SortBy=Name Descending listed {descending!r}, expected {sorted(names, reverse=True)!r}"
    )

    pages = _pages_of_one(sm, experiment)
    assert all(len(p) <= 1 for p in pages), f"a MaxResults=1 page held more rows: {pages!r}"
    assert len(pages) >= len(names), f"three trials came back in fewer pages: {pages!r}"
    paged = [name for p in pages for name in p]
    assert paged == sorted(names), (
        f"pages of one listed {paged!r}, expected each of {sorted(names)!r} exactly once in order"
    )

    by_component = _poll(
        lambda: _summaries(sm, TrialComponentName=component),
        lambda rows: [r["TrialName"] for r in rows] == [linked],
        "ListTrials(TrialComponentName) listing only the associated trial", budget,
    )
    assert by_component[0]["TrialArn"] == arns[linked], (
        f"the component filter returned ARN {by_component[0]['TrialArn']!r} for the linked trial"
    )

    removed = names[2]
    sm.delete_trial(TrialName=removed)
    after = _poll(
        lambda: _summaries(sm, ExperimentName=experiment),
        lambda rows: {r["TrialName"] for r in rows} == {names[0], names[1]},
        "ListTrials dropping the deleted trial", budget,
    )
    assert removed not in {r["TrialName"] for r in after}, f"deleted trial still listed: {after!r}"
    code, message = _refusal(lambda: sm.describe_trial(TrialName=removed))
    masked = message.replace(arns[removed], "<trial-arn>")
    assert (code, masked) == ("ResourceNotFound", "Trial '<trial-arn>' does not exist."), (
        f"DescribeTrial of the deleted trial answered {code!r} with message template {masked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
