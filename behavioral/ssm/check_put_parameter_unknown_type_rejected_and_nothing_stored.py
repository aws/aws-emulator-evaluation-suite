"""put-parameter-unknown-type-rejected-and-nothing-stored."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-unknown-type-rejected-and-nothing-stored"
GROUP = "parameter-types"
SERVICES = ["ssm"]


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {answer!r}")


def _drop(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PutParameter refuses a Type outside String, StringList and SecureString and stores nothing
    under the name, while the same write typed StringList lands and reads back as a list.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-pptype-") + "/colours"
    stamp = [{"Key": "sim2real", "Value": CHECK}]

    # Registered before the refused write: a target that accepts it must still be cleaned up.
    ctx.on_cleanup(_drop(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    code, message = _refusal(
        lambda: ssm.put_parameter(Name=name, Value="red,green", Type="StringSet", Tags=stamp)
    )
    assert code == "ValidationException", f"Type StringSet was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value 'StringSet' at 'type' failed to satisfy constraint: "
        "Member must satisfy enum value set: [SecureString, StringList, String]"
    ), f"Type StringSet was refused with message {message!r}"

    missing = _refusal(lambda: ssm.get_parameter(Name=name))
    assert missing == ("ParameterNotFound", ""), (
        f"after the refused write, reading the name answered {missing!r}"
    )

    written = ssm.put_parameter(Name=name, Value="red,green", Type="StringList", Tags=stamp)
    assert written["Version"] == 1, f"the first accepted write is version {written['Version']!r}"

    stored = ssm.get_parameter(Name=name)["Parameter"]
    assert (stored["Type"], stored["Value"], stored["Version"]) == ("StringList", "red,green", 1), (
        f"the StringList write read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
