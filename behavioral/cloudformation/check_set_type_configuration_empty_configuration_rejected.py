"""set-type-configuration-empty-configuration-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-type-configuration-empty-configuration-rejected"
GROUP = "validation"
SERVICES = ["cloudformation"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetTypeConfiguration's Configuration must match ^[\\s\\S]+$: an empty value is refused by
    validation, while a whitespace-only value passes it and is answered for the type it names.
    """
    # The SDK refuses an empty Configuration itself; the request must reach the service.
    cfn = ctx.client("cloudformation", config=Config(parameter_validation=False))
    type_name = f"Sim2real::Cfgpat::{ctx.unique_name('T')}"

    neighbour = _refusal(
        lambda: cfn.set_type_configuration(Type="RESOURCE", TypeName=type_name, Configuration=" ")
    )
    code, message = neighbour
    assert (code, message.replace(type_name, "<type>")) == (
        "TypeNotFoundException",
        "The type '<type>' cannot be found.",
    ), f"a whitespace-only Configuration was answered {neighbour!r}"

    code, message = _refusal(
        lambda: cfn.set_type_configuration(Type="RESOURCE", TypeName=type_name, Configuration="")
    )
    pattern = (
        "Value '' at 'configuration' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\s\\S]+"
    )
    length = (
        "Value '' at 'configuration' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    )
    # AWS lists the two violated constraints in either order.
    assert code == "ValidationError" and message in {
        f"2 validation errors detected: {pattern}; {length}",
        f"2 validation errors detected: {length}; {pattern}",
    }, f"an empty Configuration was refused with {(code, message)!r}"

    configs = cfn.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"Type": "RESOURCE", "TypeName": type_name}]
    )
    assert configs["TypeConfigurations"] == [], (
        f"a type that was never configured reads configurations {configs['TypeConfigurations']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
