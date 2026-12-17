"""deleted-connection-type-keeps-its-connections-and-refuses-new-ones."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-connection-type-keeps-its-connections-and-refuses-new-ones"
GROUP = "connection-type"
SERVICES = ["glue"]

_BASE_URL = "https://inventory.example.com"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _unregister(glue, type_name: str):
    """Teardown deleting ``type_name``; only EntityNotFoundException means it is gone."""

    def undo() -> None:
        try:
            glue.delete_connection_type(ConnectionType=type_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _drop_connection_and_secret(glue, sm, name: str):
    """Teardown deleting connection ``name``, then the secret Glue made for its credentials."""

    def undo() -> None:
        try:
            conn = glue.get_connection(Name=name)["Connection"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        secret = conn.get("AuthenticationConfiguration", {}).get("SecretArn")
        glue.delete_connection(ConnectionName=name)
        if not secret:
            return
        try:
            sm.delete_secret(SecretId=secret, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + 60
        while True:
            try:
                sm.describe_secret(SecretId=secret)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"the secret of connection {name} outlived its deletion by 60s")
            time.sleep(2)

    return undo


def _connection_input(name: str, type_name: str) -> dict:
    return {
        "Name": name,
        "ConnectionType": type_name,
        "ConnectionProperties": {"Url": _BASE_URL},
        "AuthenticationConfiguration": {
            "AuthenticationType": "BASIC",
            "BasicAuthenticationCredentials": {"Username": "stock_reader", "Password": "example-only"},
        },
        "ValidateCredentials": False,
    }


def _until_unregistered(glue, type_name: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeConnectionType until it refuses ``type_name``; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            glue.describe_connection_type(ConnectionType=type_name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted connection type still described after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a custom REST connection type is not blocked by a connection of that type: the
    connection still reads back with its type and URL, while a new connection of it is refused.
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    type_name = "REST-" + ctx.unique_name("sim2real-stock-").upper().replace("_", "-")
    existing = ctx.unique_name("sim2real-stock-conn-")
    later = f"{existing}-late"
    header_secret = {"Required": True, "PropertyType": "SECRET", "PropertyLocation": "HEADER"}

    glue.register_connection_type(
        ConnectionType=type_name,
        IntegrationType="REST",
        Description="warehouse stock levels",
        ConnectionProperties={"Url": {"Name": "Url", "Required": True, "PropertyType": "USER_INPUT"}},
        ConnectorAuthenticationConfiguration={
            "AuthenticationTypes": ["BASIC"],
            "BasicAuthenticationProperties": {
                "Username": {"Name": "Username", **header_secret},
                "Password": {"Name": "Password", **header_secret},
            },
        },
        RestConfiguration={
            "ValidationEndpointConfiguration": {"RequestMethod": "GET", "RequestPath": "/status"},
            "EntityConfigurations": {
                "stock": {
                    "SourceConfiguration": {
                        "RequestMethod": "GET",
                        "RequestPath": "/stock",
                        "ResponseConfiguration": {"ResultPath": "$.levels"},
                    },
                    "Schema": {"sku": {"Name": "sku", "FieldDataType": "STRING"}},
                }
            },
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_unregister(glue, type_name))

    glue.create_connection(ConnectionInput=_connection_input(existing, type_name))
    ctx.on_cleanup(_drop_connection_and_secret(glue, sm, existing))
    before = glue.get_connection(Name=existing, HidePassword=True)["Connection"]
    assert before["ConnectionType"] == type_name, (
        f"the new connection reads back type {before.get('ConnectionType')!r}"
    )

    glue.delete_connection_type(ConnectionType=type_name)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    gone = _until_unregistered(glue, type_name, budget)
    assert gone == ("InvalidInputException", "The connection type does not exist."), (
        f"describing the deleted connection type gave {gone!r}"
    )

    after = glue.get_connection(Name=existing, HidePassword=True)["Connection"]
    assert after["ConnectionType"] == type_name, (
        f"after the type was deleted the connection reads back type {after.get('ConnectionType')!r}"
    )
    after_url = after["ConnectionProperties"].get("URL")
    assert after_url == _BASE_URL, f"after the type was deleted the connection URL is {after_url!r}"
    after_auth = after["AuthenticationConfiguration"]["AuthenticationType"]
    assert after_auth == "BASIC", f"after the type was deleted the auth type is {after_auth!r}"

    ctx.on_cleanup(_drop_connection_and_secret(glue, sm, later))
    refused = _refusal(lambda: glue.create_connection(ConnectionInput=_connection_input(later, type_name)))
    assert refused == ("InvalidInputException", "The connection type does not exist."), (
        f"creating a connection of the deleted type was answered {refused!r}"
    )
    absent = _refusal(lambda: glue.get_connection(Name=later))
    assert absent == (
        "EntityNotFoundException",
        f"Connection with name {later} in account {ctx.account} is not found",
    ), f"reading the refused connection gave {absent!r}"

    again = _refusal(lambda: glue.delete_connection_type(ConnectionType=type_name))
    assert again == ("EntityNotFoundException", f"Connection type {type_name} does not exist"), (
        f"deleting the connection type a second time gave {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
