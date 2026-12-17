"""template-naming-deleted-key-pair-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-naming-deleted-key-pair-rejected"
GROUP = "configuration-validation"
SERVICES = ["ec2", "elasticbeanstalk"]

_LAUNCH_NS = "aws:autoscaling:launchconfiguration"


def _refusal(call):
    """``(code, message)`` of the refused ``call``; a call that succeeds raises with its result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {result!r}")


def _stored_key(eb, app, template):
    """The EC2KeyName value a stored template holds."""
    stored = eb.describe_configuration_settings(ApplicationName=app, TemplateName=template)[
        "ConfigurationSettings"
    ][0]["OptionSettings"]
    return [
        o.get("Value")
        for o in stored
        if o["Namespace"] == _LAUNCH_NS and o["OptionName"] == "EC2KeyName"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A configuration template naming an EC2 key pair is accepted while the key pair exists,
    refused once it is deleted from EC2, and accepted again after it is re-created.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    ec2 = ctx.client("ec2")
    eb = ctx.client("elasticbeanstalk")
    name = ctx.unique_name("sim2real-xsvc-ebk-")
    labels = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    stacks = [
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if "Amazon Linux 2023" in s and "running Python" in s
    ]
    assert stacks, "no Amazon Linux 2023 Python solution stack is offered"
    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))

    ec2.create_key_pair(KeyName=name, KeyType="ed25519", TagSpecifications=labels)
    ctx.on_cleanup(lambda: ec2.delete_key_pair(KeyName=name))
    key_setting = [{"Namespace": _LAUNCH_NS, "OptionName": "EC2KeyName", "Value": name}]

    def template(label):
        return eb.create_configuration_template(
            ApplicationName=name,
            TemplateName=label,
            SolutionStackName=stacks[0],
            OptionSettings=key_setting,
        )

    template("while-present")
    assert _stored_key(eb, name, "while-present") == [name], (
        "the accepted template does not hold the key pair name"
    )

    ec2.delete_key_pair(KeyName=name)
    missing = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name]))
    assert missing == (
        "InvalidKeyPair.NotFound",
        f"The key pair '{name}' does not exist",
    ), f"EC2 still describes the deleted key pair: {missing!r}"

    got = _refusal(lambda: template("after-delete"))
    assert got == (
        "ConfigurationValidationException",
        f"Configuration validation exception: Invalid option value: '{name}' (Namespace: "
        f"'{_LAUNCH_NS}', OptionName: 'EC2KeyName'): The key pair '{name}' does not exist",
    ), f"a template naming the deleted key pair was refused with {got!r}"
    listed = eb.describe_applications(ApplicationNames=[name])["Applications"][0][
        "ConfigurationTemplates"
    ]
    assert sorted(listed) == ["while-present"], (
        f"after the refusal the application lists templates {sorted(listed)!r}"
    )

    ec2.create_key_pair(KeyName=name, KeyType="ed25519", TagSpecifications=labels)
    template("after-delete")
    assert _stored_key(eb, name, "after-delete") == [name], (
        "with the key pair re-created the identical template does not hold its name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
