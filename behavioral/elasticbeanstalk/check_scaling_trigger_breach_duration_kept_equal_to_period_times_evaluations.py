"""scaling-trigger-breach-duration-kept-equal-to-period-times-evaluations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scaling-trigger-breach-duration-kept-equal-to-period-times-evaluations"
GROUP = "scaling-triggers"
SERVICES = ["elasticbeanstalk"]

_TRIGGER = "aws:autoscaling:trigger"
_TIMING = ("BreachDuration", "Period", "EvaluationPeriods")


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


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Elastic Beanstalk stores scaling trigger timing with BreachDuration = Period x
    EvaluationPeriods, adjusting a value the request left inconsistent and keeping consistent ones.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    app = ctx.unique_name("sim2real-ebtrig-")
    platforms = [
        s for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and "running Python" in s
    ]
    assert platforms, "no Amazon Linux 2023 Python platform is offered"
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    ))

    def timing_of(template, sent):
        eb.create_configuration_template(
            ApplicationName=app,
            TemplateName=template,
            SolutionStackName=platforms[0],
            OptionSettings=[
                {"Namespace": _TRIGGER, "OptionName": k, "Value": str(v)} for k, v in sent.items()
            ],
        )
        rows = eb.describe_configuration_settings(ApplicationName=app, TemplateName=template)[
            "ConfigurationSettings"
        ][0]["OptionSettings"]
        values = {
            o["OptionName"]: o.get("Value")
            for o in rows
            if o["Namespace"] == _TRIGGER and o["OptionName"] in _TIMING
        }
        return {k: int(values[k]) for k in _TIMING if values.get(k) is not None}

    cases = {
        # Period and EvaluationPeriods as sent; BreachDuration follows them.
        "explicit": ({"BreachDuration": 7, "Period": 2, "EvaluationPeriods": 1},
                     {"BreachDuration": 2, "Period": 2, "EvaluationPeriods": 1}),
        # BreachDuration alone over the default 5-minute period moves EvaluationPeriods.
        "breach-only": ({"BreachDuration": 10},
                        {"BreachDuration": 10, "Period": 5, "EvaluationPeriods": 2}),
        # Period alone over the default single evaluation moves BreachDuration.
        "period-only": ({"Period": 3},
                        {"BreachDuration": 3, "Period": 3, "EvaluationPeriods": 1}),
        "consistent": ({"BreachDuration": 6, "Period": 3, "EvaluationPeriods": 2},
                       {"BreachDuration": 6, "Period": 3, "EvaluationPeriods": 2}),
        "defaults": ({}, {"BreachDuration": 5, "Period": 5, "EvaluationPeriods": 1}),
    }
    stored = {template: timing_of(template, sent) for template, (sent, _) in cases.items()}
    for template, (sent, expected) in cases.items():
        got = stored[template]
        assert got == expected, f"template {template!r} sent {sent!r} and stores {got!r}"
        assert got["BreachDuration"] == got["Period"] * got["EvaluationPeriods"], (
            f"template {template!r} stores timing that breaks the relation: {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
