"""delete-parameters-empty-name-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameters-empty-name-rejected"
GROUP = "parameter-batch-delete"
SERVICES = ["ssm"]

# An empty name never leaves the SDK unless its own validation is off.
_NO_SDK_CHECKS = Config(parameter_validation=False)


def _fails_with(call):
    """(code, message) the refused ``call`` returns; raises if AWS accepts it."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteParameters refuses a whole batch holding an empty name and deletes nothing in it;
    the same batch with a one-character-or-longer unknown name deletes and reports per name.
    """
    ssm = ctx.client("ssm", config=_NO_SDK_CHECKS)
    base = "/" + ctx.unique_name("sim2real-dpe-")
    victim = f"{base}/victim"
    ssm.put_parameter(
        Name=victim, Value="still-here", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _gone(ssm, victim))

    code, message = _fails_with(lambda: ssm.delete_parameters(Names=[victim, ""]))
    assert code == "ValidationException", f"a batch with an empty name gave {code!r}: {message!r}"
    assert message == (
        f"1 validation error detected: Value '[{victim}, ]' at 'names' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 2048, Member must have length greater than or equal to 1]"
    ), f"a batch with an empty name gave message {message!r}"

    kept = ssm.get_parameter(Name=victim)["Parameter"]
    assert (kept["Value"], kept["Version"]) == ("still-here", 1), (
        f"after the refused batch the parameter reads {kept['Value']!r} at version {kept['Version']!r}"
    )

    # The legal neighbour: a non-empty name that was never created.
    absent = f"{base}/never-made"
    done = ssm.delete_parameters(Names=[victim, absent])
    assert done["DeletedParameters"] == [victim], (
        f"the accepted batch deleted {done['DeletedParameters']!r}"
    )
    assert done["InvalidParameters"] == [absent], (
        f"the accepted batch reported {done['InvalidParameters']!r} as invalid, expected {[absent]!r}"
    )

    code, message = _fails_with(lambda: ssm.get_parameter(Name=victim))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"reading the deleted parameter gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
