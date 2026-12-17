"""configuration-template-mixed-architecture-instance-types-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-template-mixed-architecture-instance-types-rejected"
GROUP = "instance-types"
SERVICES = ["ec2", "elasticbeanstalk"]

_NS = "aws:ec2:instances"
_X86_PAIR = ("t3.micro", "t3a.micro")
_ARM = "t4g.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_code(fn):
    """The (code, message) ``fn()`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _architectures(ec2, types):
    """Map each instance type to the set of architectures EC2 says it supports."""
    found = ec2.describe_instance_types(InstanceTypes=list(types))["InstanceTypes"]
    return {
        t["InstanceType"]: set(t["ProcessorInfo"]["SupportedArchitectures"]) for t in found
    }


def _template_names(eb, app):
    apps = eb.describe_applications(ApplicationNames=[app])["Applications"]
    assert len(apps) == 1, f"describing application {app!r} returned {len(apps)} entries"
    return sorted(apps[0].get("ConfigurationTemplates", []))


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A configuration template whose InstanceTypes mix x86_64 and arm64 types, as EC2 classifies
    them, is refused and not stored, while a same-architecture list is stored verbatim.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    ec2 = ctx.client("ec2")
    eb = ctx.client("elasticbeanstalk")
    app = ctx.unique_name("sim2real-xsvc-ebarch-")

    arch = _architectures(ec2, (*_X86_PAIR, _ARM))
    assert sorted(arch) == sorted((*_X86_PAIR, _ARM)), f"EC2 described types {sorted(arch)!r}"
    for name in _X86_PAIR:
        assert arch[name] == {"x86_64"}, f"EC2 lists {name} architectures {sorted(arch[name])!r}"
    assert arch[_ARM] == {"arm64"}, f"EC2 lists {_ARM} architectures {sorted(arch[_ARM])!r}"

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = sorted(s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s)
    assert python, f"none of the {len(stacks)} solution stacks is an Amazon Linux 2023 Python one"
    stack = python[-1]

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True),
            "InvalidParameterValue",
        )
    )

    mixed_name = f"{app}-mixed"
    mixed = f"{_X86_PAIR[0]},{_ARM}"

    def create_mixed():
        resp = eb.create_configuration_template(
            ApplicationName=app,
            TemplateName=mixed_name,
            SolutionStackName=stack,
            OptionSettings=[{"Namespace": _NS, "OptionName": "InstanceTypes", "Value": mixed}],
        )
        ctx.on_cleanup(
            _teardown(
                lambda: eb.delete_configuration_template(
                    ApplicationName=app, TemplateName=mixed_name
                ),
                "InvalidParameterValue",
            )
        )
        return resp

    code, message = _error_code(create_mixed)
    assert code == "ConfigurationValidationException", (
        f"a mixed-architecture InstanceTypes list was refused with {code!r}: {message!r}"
    )
    expected = (
        "Configuration validation exception: Invalid option specification "
        f"(Namespace: '{_NS}', OptionName: 'InstanceTypes'): The selected instance types "
        f"({mixed}) belong to different architectures. Choose instance types that are all "
        "part of the same architecture."
    )
    assert message == expected, (
        f"the refusal message was {message!r}"
    )
    assert mixed_name not in _template_names(eb, app), (
        f"the refused template {mixed_name!r} is listed under the application"
    )

    same_name = f"{app}-x86"
    same = ",".join(_X86_PAIR)
    eb.create_configuration_template(
        ApplicationName=app,
        TemplateName=same_name,
        SolutionStackName=stack,
        OptionSettings=[{"Namespace": _NS, "OptionName": "InstanceTypes", "Value": same}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_configuration_template(ApplicationName=app, TemplateName=same_name),
            "InvalidParameterValue",
        )
    )
    listed = _template_names(eb, app)
    assert listed == [same_name], f"the application lists templates {listed!r}"
    settings = eb.describe_configuration_settings(ApplicationName=app, TemplateName=same_name)[
        "ConfigurationSettings"
    ]
    stored = [
        o.get("Value")
        for s in settings
        for o in s["OptionSettings"]
        if o["Namespace"] == _NS and o["OptionName"] == "InstanceTypes"
    ]
    assert stored == [same], f"the stored template's InstanceTypes settings are {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
