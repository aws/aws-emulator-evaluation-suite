"""register-instance-invalid-instance-id-character-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-instance-invalid-instance-id-character-rejected"
GROUP = "validation"
SERVICES = ["servicediscovery"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterInstance rejects an InstanceId that holds a character outside its allowed
    alphanumeric-plus-punctuation set (a space) with InvalidInput and creates nothing; the
    same id with the space removed is accepted and GetInstance reads it back.
    """
    sd = ctx.client("servicediscovery")

    ns_name = ctx.unique_name("sim2real-behav-sd-ns-badchar-")
    namespace_id = _create_http_namespace(ctx, sd, ns_name)

    svc_name = ctx.unique_name("sim2real-behav-sd-svc-badchar-")
    service_id = sd.create_service(
        Name=svc_name, NamespaceId=namespace_id, Tags=[{"Key": "Name", "Value": svc_name}]
    )["Service"]["Id"]
    ctx.on_cleanup(lambda: _delete_service(sd, service_id))

    base_id = ctx.unique_name("sim2real-behav-sd-inst-badchar-")
    illegal_id = base_id + " x"

    code, message = _error_code(
        lambda: sd.register_instance(
            ServiceId=service_id, InstanceId=illegal_id, Attributes={"custom": "v"}
        )
    )
    expected_message = (
        f"1 validation error detected: Value '{illegal_id}' at 'instanceId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^[0-9a-zA-Z_/:.@-]+$"
    )
    assert (code, message) == ("InvalidInput", expected_message), (
        f"expected InvalidInput with an exact pattern-constraint message for an InstanceId "
        f"holding a space, got {(code, message)!r}"
    )

    not_found = _error_code(
        lambda: sd.get_instance(ServiceId=service_id, InstanceId=illegal_id)
    )
    assert not_found == ("InstanceNotFound", illegal_id), (
        f"a rejected RegisterInstance must create nothing, but GetInstance returned {not_found!r}"
    )
    listed = sd.list_instances(ServiceId=service_id)["Instances"]
    assert listed == [], (
        f"rejected RegisterInstance must create nothing, but ListInstances returned {listed!r}"
    )

    # Positive control: the same id with the illegal character removed is accepted.
    legal_id = base_id + "x"
    reg = sd.register_instance(
        ServiceId=service_id, InstanceId=legal_id, Attributes={"custom": "v"}
    )
    ctx.on_cleanup(lambda: _deregister_instance(sd, service_id, legal_id))
    op = _wait_operation(sd, reg["OperationId"])
    assert op["Status"] == "SUCCESS", (
        f"expected the legal InstanceId to be accepted, operation ended in {op['Status']}: "
        f"{op.get('ErrorMessage')}"
    )
    fetched = sd.get_instance(ServiceId=service_id, InstanceId=legal_id)["Instance"]
    assert fetched["Id"] == legal_id, f"GetInstance returned Id {fetched['Id']!r}, expected {legal_id!r}"


# =====

def _error_code(fn):
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.5, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _wait_operation(sd, operation_id, timeout_s=60.0, interval_s=1.5):
    return _poll_until(
        lambda: sd.get_operation(OperationId=operation_id)["Operation"],
        lambda op: op.get("Status") in ("SUCCESS", "FAIL"),
        timeout_s=timeout_s, interval_s=interval_s,
        description=f"operation {operation_id}",
    )


def _wait_operation_or_pending(sd, operation_id, timeout_s, interval_s=1.5):
    """The operation at a terminal state, or still non-terminal once ``timeout_s`` runs out.

    A still-pending delete is not a failure: AWS completes it asynchronously past our budget.
    """
    deadline = time.monotonic() + timeout_s
    op = sd.get_operation(OperationId=operation_id)["Operation"]
    while op.get("Status") not in ("SUCCESS", "FAIL") and time.monotonic() < deadline:
        time.sleep(interval_s)
        op = sd.get_operation(OperationId=operation_id)["Operation"]
    return op


def _create_http_namespace(ctx, sd, name) -> str:
    resp = sd.create_http_namespace(Name=name, Tags=[{"Key": "Name", "Value": name}])
    op = _wait_operation(sd, resp["OperationId"])
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"CreateHttpNamespace ended in {op['Status']}: {op.get('ErrorMessage')}")
    namespace_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _delete_namespace(sd, namespace_id))
    return namespace_id


def _delete_namespace(sd, namespace_id) -> None:
    try:
        resp = sd.delete_namespace(Id=namespace_id)
    except sd.exceptions.NamespaceNotFound:
        return
    op = _wait_operation_or_pending(sd, resp["OperationId"], timeout_s=30.0)
    if op["Status"] == "FAIL":
        raise AssertionError(f"DeleteNamespace ended in FAIL: {op.get('ErrorMessage')}")


def _delete_service(sd, service_id) -> None:
    try:
        sd.delete_service(Id=service_id)
    except sd.exceptions.ServiceNotFound:
        return


def _deregister_instance(sd, service_id, instance_id) -> None:
    try:
        resp = sd.deregister_instance(ServiceId=service_id, InstanceId=instance_id)
    except (sd.exceptions.InstanceNotFound, sd.exceptions.ServiceNotFound):
        return
    op = _wait_operation_or_pending(sd, resp["OperationId"], timeout_s=20.0)
    if op["Status"] == "FAIL":
        raise AssertionError(f"DeregisterInstance ended in FAIL: {op.get('ErrorMessage')}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
