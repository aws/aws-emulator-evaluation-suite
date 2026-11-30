"""update-service-attributes-over-30-entries-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-attributes-over-30-entries-rejected"
GROUP = "negative-classes"
SERVICES = ["servicediscovery"]

_HEAD = "1 validation error detected: Value '{"
_TAIL = (
    "}' at 'attributes' failed to satisfy constraint: "
    "Member must have length less than or equal to 30"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _echoed_map(message: str) -> dict[str, str] | None:
    """The ``key=value`` pairs the message echoes between its fixed text, or None if it does not."""
    if not (message.startswith(_HEAD) and message.endswith(_TAIL)):
        return None
    inner = message[len(_HEAD) : len(message) - len(_TAIL)]
    pairs = {}
    for item in inner.split(", "):
        key, sep, value = item.partition("=")
        if not sep or key in pairs:
            return None
        pairs[key] = value
    return pairs


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateServiceAttributes refuses 35 attributes (maximum 30) with InvalidInput.

    The refusal echoes every entry it was sent and leaves the stored attributes unchanged;
    30 attributes are accepted and GetServiceAttributes reads all of them back.
    """
    sd = ctx.client("servicediscovery")
    stem = ctx.unique_name("sim2real-sdattrcap-")
    sd_tags = [{"Key": "sim2real", "Value": CHECK}]

    def operation(operation_id: str) -> dict:
        # Namespace create and delete run asynchronously; poll the operation to its terminal state.
        deadline = time.monotonic() + 120
        while True:
            op = sd.get_operation(OperationId=operation_id)["Operation"]
            if op["Status"] in ("SUCCESS", "FAIL"):
                return op
            assert time.monotonic() < deadline, f"operation {operation_id} is still {op!r}"
            time.sleep(2)

    def delete_namespace(namespace_id: str) -> None:
        op = operation(sd.delete_namespace(Id=namespace_id)["OperationId"])
        assert op["Status"] == "SUCCESS", f"DeleteNamespace ended as {op!r}"

    created = operation(sd.create_http_namespace(
        Name=f"{stem}-ns", CreatorRequestId=f"{stem}-ns", Tags=sd_tags)["OperationId"])
    assert created["Status"] == "SUCCESS", f"CreateHttpNamespace ended as {created!r}"
    namespace_id = created["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_teardown(lambda: delete_namespace(namespace_id), "NamespaceNotFound"))
    service_id = sd.create_service(
        Name=f"{stem}-svc", NamespaceId=namespace_id, CreatorRequestId=f"{stem}-svc",
        Tags=sd_tags)["Service"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=service_id), "ServiceNotFound"))

    at_limit = {f"key{i}": f"value{i}" for i in range(30)}
    accepted = sd.update_service_attributes(ServiceId=service_id, Attributes=at_limit)
    assert set(accepted) <= {"ResponseMetadata"}, f"30 attributes answered {accepted!r}"

    over = {f"key{i}": "v" for i in range(35)}
    try:
        answer = sd.update_service_attributes(ServiceId=service_id, Attributes=over)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"UpdateServiceAttributes with 35 attributes was accepted: {answer!r}")
    assert code == "InvalidInput", f"35 attributes were refused with {code!r}: {message[:300]!r}"
    # AWS echoes the map in an order of its own: the text around it is exact, the entries unordered.
    assert message.startswith(_HEAD) and message.endswith(_TAIL), (
        f"the refusal does not read {_HEAD!r}<entries>{_TAIL!r}; it reads {message[:300]!r}"
    )
    echoed = _echoed_map(message)
    assert echoed is not None, (
        f"the echoed entries do not parse as key=value pairs: {message[:300]!r}"
    )
    assert echoed == over, (
        f"the refusal echoes {len(echoed)} entries, of which "
        f"{sum(1 for k, v in echoed.items() if over.get(k) == v)} match the 35 sent"
    )

    stored = sd.get_service_attributes(ServiceId=service_id)["ServiceAttributes"]
    assert stored["Attributes"] == at_limit, (
        f"after the refusal the service holds {len(stored['Attributes'])} attributes, of which "
        f"{sum(1 for k, v in stored['Attributes'].items() if at_limit.get(k) == v)} are the 30 set"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
