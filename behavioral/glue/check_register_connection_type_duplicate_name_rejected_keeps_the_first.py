"""register-connection-type-duplicate-name-rejected-keeps-the-first."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-connection-type-duplicate-name-rejected-keeps-the-first"
GROUP = "connection-type"
SERVICES = ["glue"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _registration(type_name: str, description: str, path: str) -> dict:
    """A REST connection type with basic auth whose one entity is read from ``path``."""
    header_secret = {"Required": True, "PropertyType": "SECRET", "PropertyLocation": "HEADER"}
    return {
        "ConnectionType": type_name,
        "IntegrationType": "REST",
        "Description": description,
        "ConnectionProperties": {
            "Url": {"Name": "Url", "Required": True, "PropertyType": "USER_INPUT"},
        },
        "ConnectorAuthenticationConfiguration": {
            "AuthenticationTypes": ["BASIC"],
            "BasicAuthenticationProperties": {
                "Username": {"Name": "Username", **header_secret},
                "Password": {"Name": "Password", **header_secret},
            },
        },
        "RestConfiguration": {
            "ValidationEndpointConfiguration": {"RequestMethod": "GET", "RequestPath": "/health"},
            "EntityConfigurations": {
                "tickets": {
                    "SourceConfiguration": {
                        "RequestMethod": "GET",
                        "RequestPath": path,
                        "ResponseConfiguration": {"ResultPath": "$.tickets"},
                    },
                    "Schema": {"ticket_id": {"Name": "ticket_id", "FieldDataType": "STRING"}},
                }
            },
        },
        "Tags": {"sim2real": CHECK},
    }


def _unregister(glue, type_name: str):
    """Teardown deleting ``type_name``; only EntityNotFoundException means it is gone."""

    def undo() -> None:
        try:
            glue.delete_connection_type(ConnectionType=type_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _tickets_path(glue, type_name: str) -> str:
    rest = glue.describe_connection_type(ConnectionType=type_name)["RestConfiguration"]
    return rest["EntityConfigurations"]["tickets"]["SourceConfiguration"]["RequestPath"]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Registering a connection type under a name already registered is refused and the first
    definition stays as it was; once that type is deleted, the same registration succeeds.
    """
    glue = ctx.client("glue")
    type_name = "REST-" + ctx.unique_name("sim2real-tickets-").upper().replace("_", "-")
    first = _registration(type_name, "helpdesk tickets, first definition", "/api/tickets")
    second = _registration(type_name, "helpdesk tickets, second definition", "/api/v2/tickets")

    glue.register_connection_type(**first)
    ctx.on_cleanup(_unregister(glue, type_name))
    first_path = _tickets_path(glue, type_name)
    assert first_path == "/api/tickets", f"the first registration reads back path {first_path!r}"

    refused = _refusal(lambda: glue.register_connection_type(**second))
    assert refused == ("AlreadyExistsException", f"Connection type already exists: {type_name}"), (
        f"a second registration under the same name was answered {refused!r}"
    )

    kept = glue.describe_connection_type(ConnectionType=type_name)
    assert kept["Description"] == first["Description"], (
        f"after the refused registration the description reads {kept.get('Description')!r}"
    )
    kept_path = kept["RestConfiguration"]["EntityConfigurations"]["tickets"]["SourceConfiguration"][
        "RequestPath"
    ]
    assert kept_path == "/api/tickets", (
        f"after the refused registration the tickets entity path reads {kept_path!r}"
    )

    glue.delete_connection_type(ConnectionType=type_name)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    gone = _until_unregistered(glue, type_name, budget)
    assert gone == ("InvalidInputException", "The connection type does not exist."), (
        f"describing the deleted connection type gave {gone!r}"
    )

    glue.register_connection_type(**second)
    replaced = glue.describe_connection_type(ConnectionType=type_name)
    assert replaced["Description"] == second["Description"], (
        f"the re-registered type describes as {replaced.get('Description')!r}"
    )
    second_path = _tickets_path(glue, type_name)
    assert second_path == "/api/v2/tickets", (
        f"the re-registered type reads back entity path {second_path!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
