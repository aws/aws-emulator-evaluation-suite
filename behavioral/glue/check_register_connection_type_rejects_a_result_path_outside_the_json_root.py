"""register-connection-type-rejects-a-result-path-outside-the-json-root."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-connection-type-rejects-a-result-path-outside-the-json-root"
GROUP = "connection-type"
SERVICES = ["glue"]

_RESULT_PATH_PATTERN = r"\$(\[[^\]]+\])*(\.[a-zA-Z0-9_.@\[\]\(\)\*-]+)*"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo_unless_gone(undo, *gone_codes: str):
    """Teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _register(glue, type_name: str, result_path: str):
    secret_header = {"Required": True, "PropertyType": "SECRET", "PropertyLocation": "HEADER"}
    return glue.register_connection_type(
        ConnectionType=type_name,
        IntegrationType="REST",
        ConnectionProperties={
            "Url": {"Name": "Url", "Required": True, "PropertyType": "USER_INPUT"},
        },
        ConnectorAuthenticationConfiguration={
            "AuthenticationTypes": ["BASIC"],
            "BasicAuthenticationProperties": {
                "Username": {"Name": "Username", **secret_header},
                "Password": {"Name": "Password", **secret_header},
            },
        },
        RestConfiguration={
            "GlobalSourceConfiguration": {
                "RequestMethod": "GET",
                "RequestPath": "/v1/invoices",
                "ResponseConfiguration": {"ResultPath": result_path},
            },
        },
        Tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A response ResultPath must be a JSONPath rooted at `$`: `$.invoices` registers, while the
    bare `invoices` is refused with the member's pattern and leaves no connection type behind.
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-invoices-").upper().replace("_", "-")
    rooted = f"REST-{base}-ROOTED"
    bare = f"REST-{base}-BARE"

    _register(glue, rooted, "$.invoices")
    ctx.on_cleanup(_undo_unless_gone(
        lambda: glue.delete_connection_type(ConnectionType=rooted), "EntityNotFoundException"
    ))
    control = glue.describe_connection_type(ConnectionType=rooted)
    stored = control["RestConfiguration"]["GlobalSourceConfiguration"]["ResponseConfiguration"]
    assert stored == {"ResultPath": "$.invoices"}, (
        f"the rooted ResultPath read back as {stored!r}"
    )

    try:
        got = _refusal(lambda: _register(glue, bare, "invoices"))
    finally:
        ctx.on_cleanup(_undo_unless_gone(
            lambda: glue.delete_connection_type(ConnectionType=bare), "EntityNotFoundException"
        ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'invoices' at "
        "'restConfiguration.globalSourceConfiguration.responseConfiguration.resultPath' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {_RESULT_PATH_PATTERN}",
    )
    assert got == expected, f"registering ResultPath 'invoices' answered {got!r}, expected {expected!r}"

    absent = _refusal(lambda: glue.describe_connection_type(ConnectionType=bare))
    assert absent == ("InvalidInputException", "The connection type does not exist."), (
        f"the refused type must not exist afterwards; DescribeConnectionType answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
