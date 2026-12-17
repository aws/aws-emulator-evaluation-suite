"""managed-platform-updates-without-update-level-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-platform-updates-without-update-level-rejected"
GROUP = "managed-updates"
SERVICES = ["elasticbeanstalk"]

_ACTIONS = "aws:elasticbeanstalk:managedactions"
_UPDATES = "aws:elasticbeanstalk:managedactions:platformupdate"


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


def _refusal(call):
    """``(code, message)`` of the refused call; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _stored(eb, app, template):
    """``{(namespace, option): value}`` of the template's managed-update settings."""
    rows = eb.describe_configuration_settings(ApplicationName=app, TemplateName=template)[
        "ConfigurationSettings"
    ][0]["OptionSettings"]
    return {
        (o["Namespace"], o["OptionName"]): o.get("Value")
        for o in rows
        if o["Namespace"] in (_ACTIONS, _UPDATES)
    }


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateLevel has no default, so turning managed platform updates on without it is refused;
    the same settings with UpdateLevel patch are saved with managed updates enabled.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environment-platform-update-managed.html
    """
    eb = ctx.client("elasticbeanstalk")
    app = ctx.unique_name("sim2real-ebmpu-")
    platforms = [
        s for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and "running Python" in s
    ]
    assert platforms, "no Amazon Linux 2023 Python platform is offered"
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    ))

    def save(template, settings):
        return eb.create_configuration_template(
            ApplicationName=app,
            TemplateName=template,
            SolutionStackName=platforms[0],
            OptionSettings=[
                {"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings
            ],
        )

    save("plain", [])
    plain = _stored(eb, app, "plain")
    assert plain.get((_ACTIONS, "ManagedActionsEnabled")) == "false", (
        f"a template with no settings stores managed actions as {plain!r}"
    )
    assert (_UPDATES, "UpdateLevel") in plain and plain[(_UPDATES, "UpdateLevel")] is None, (
        f"a template with no settings stores UpdateLevel as {plain.get((_UPDATES, 'UpdateLevel'))!r}"
    )
    described = eb.describe_configuration_options(
        ApplicationName=app,
        TemplateName="plain",
        Options=[{"Namespace": _UPDATES, "OptionName": "UpdateLevel"}],
    )["Options"]
    assert [(o["Name"], "DefaultValue" in o, o.get("ValueOptions")) for o in described] == [
        ("UpdateLevel", False, ["patch", "minor"])
    ], f"UpdateLevel is described as {described!r}"

    window = (_ACTIONS, "PreferredStartTime", "Tue:09:00")
    enable = (_ACTIONS, "ManagedActionsEnabled", "true")
    refused = _refusal(lambda: save("managed", [enable, window]))
    assert refused == (
        "ConfigurationValidationException",
        f"Configuration validation exception: Invalid option specification (Namespace: "
        f"'{_ACTIONS}', OptionName: 'ManagedActionsEnabled'): The following options must be "
        f"configured to enable managed platform updates: UpdateLevel.",
    ), f"enabling managed updates without UpdateLevel was answered {refused!r}"
    absent = _refusal(
        lambda: eb.describe_configuration_settings(ApplicationName=app, TemplateName="managed")
    )
    assert absent == (
        "InvalidParameterValue",
        f"No Configuration Template named '{app}/managed' found.",
    ), f"the refused template reads back as {absent!r}"

    saved = save("managed", [enable, window, (_UPDATES, "UpdateLevel", "patch")])
    assert saved["TemplateName"] == "managed", f"the repaired template came back {saved!r}"
    managed = _stored(eb, app, "managed")
    expected = {
        (_ACTIONS, "ManagedActionsEnabled"): "true",
        (_ACTIONS, "PreferredStartTime"): "Tue:09:00",
        (_UPDATES, "UpdateLevel"): "patch",
    }
    assert {k: managed.get(k) for k in expected} == expected, (
        f"the repaired template stores {managed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
