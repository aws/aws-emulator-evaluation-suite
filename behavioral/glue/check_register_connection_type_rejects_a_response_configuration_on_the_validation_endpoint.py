"""register-connection-type-rejects-a-response-configuration-on-the-validation-endpoint."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-connection-type-rejects-a-response-configuration-on-the-validation-endpoint"
GROUP = "connection-type"
SERVICES = ["glue"]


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


def _register(glue, type_name: str, health: dict):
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
                "RequestPath": "/v3/tickets",
                "ResponseConfiguration": {"ResultPath": "$.tickets"},
            },
            "ValidationEndpointConfiguration": health,
        },
        Tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A validation endpoint only answers whether a connection works, so RegisterConnectionType
    refuses one that carries a ResponseConfiguration and registers nothing under that name.
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-tickets-").upper().replace("_", "-")
    accepted = f"REST-{base}-OK"
    refused = f"REST-{base}-NO"
    health = {"RequestMethod": "GET", "RequestPath": "/v3/status"}

    _register(glue, accepted, health)
    ctx.on_cleanup(_undo_unless_gone(
        lambda: glue.delete_connection_type(ConnectionType=accepted), "EntityNotFoundException"
    ))
    control = glue.describe_connection_type(ConnectionType=accepted)
    assert control["RestConfiguration"]["ValidationEndpointConfiguration"] == health, (
        f"the accepted type's validation endpoint read back as "
        f"{control['RestConfiguration'].get('ValidationEndpointConfiguration')!r}"
    )

    with_response = {**health, "ResponseConfiguration": {"ResultPath": "$.state"}}
    try:
        got = _refusal(lambda: _register(glue, refused, with_response))
    finally:
        ctx.on_cleanup(_undo_unless_gone(
            lambda: glue.delete_connection_type(ConnectionType=refused), "EntityNotFoundException"
        ))
    assert got == (
        "InvalidInputException",
        "[RestConfiguration.ValidationEndpointConfiguration.ResponseConfiguration is not supported.]",
    ), f"registering a validation endpoint with a ResponseConfiguration answered {got!r}"

    absent = _refusal(lambda: glue.describe_connection_type(ConnectionType=refused))
    assert absent == ("InvalidInputException", "The connection type does not exist."), (
        f"the refused type must not exist afterwards; DescribeConnectionType answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
