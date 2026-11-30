"""discover-instances-max-results-out-of-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "discover-instances-max-results-out-of-range-rejected"
GROUP = "discover-instances"
SERVICES = ["servicediscovery"]

_ADDRESSES = ("192.0.2.61", "192.0.2.62", "192.0.2.63")


def _refusal(call):
    """Return (code, message) of the ClientError ``call`` raises; raise if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(sd, operation_id: str, what: str, budget_s: float = 120.0) -> dict:
    """Poll an asynchronous Cloud Map operation until it succeeds; raise on FAIL or timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] == "SUCCESS":
            return op
        if op["Status"] == "FAIL":
            raise AssertionError(f"{what} ended FAIL: {op.get('ErrorCode')!r} {op.get('ErrorMessage')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {op['Status']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DiscoverInstances caps its answer at MaxResults (1..1000): 1 and 2 return that many distinct
    registered instances, 1000 returns all three, and 1001 and 0 are refused with a validation error."""
    sd = ctx.client("servicediscovery")
    sd_raw = ctx.client("servicediscovery", config=Config(parameter_validation=False))
    marker = [{"Key": "sim2real", "Value": CHECK}]

    ns_name = ctx.unique_name("sim2real-behav-sd-maxres-ns-")
    created = sd.create_http_namespace(Name=ns_name, Tags=marker)
    namespace_id = _settle(sd, created["OperationId"], "CreateHttpNamespace")["Targets"]["NAMESPACE"]

    def _drop_namespace(nid=namespace_id):
        _settle(sd, sd.delete_namespace(Id=nid)["OperationId"], "DeleteNamespace")

    ctx.on_cleanup(_teardown(_drop_namespace, "NamespaceNotFound"))
    assert re.fullmatch(r"ns-[a-z0-9]+", namespace_id), f"namespace id {namespace_id!r} is not ns-<id>"

    svc_name = ctx.unique_name("sim2real-behav-sd-maxres-svc-")
    service_id = sd.create_service(Name=svc_name, NamespaceId=namespace_id, Tags=marker)["Service"]["Id"]
    ctx.on_cleanup(_teardown(lambda sid=service_id: sd.delete_service(Id=sid), "ServiceNotFound"))
    assert re.fullmatch(r"srv-[a-z0-9]+", service_id), f"service id {service_id!r} is not srv-<id>"

    registered = set()
    for address in _ADDRESSES:
        instance_id = ctx.unique_name("sim2real-behav-sd-maxres-i-")
        op_id = sd.register_instance(
            ServiceId=service_id, InstanceId=instance_id, Attributes={"AWS_INSTANCE_IPV4": address}
        )["OperationId"]

        def _deregister(iid=instance_id):
            reply = sd.deregister_instance(ServiceId=service_id, InstanceId=iid)
            _settle(sd, reply["OperationId"], f"DeregisterInstance {iid}")

        ctx.on_cleanup(_teardown(_deregister, "InstanceNotFound"))
        _settle(sd, op_id, f"RegisterInstance {instance_id}")
        registered.add(instance_id)

    def _discover(client, limit):
        return client.discover_instances(NamespaceName=ns_name, ServiceName=svc_name, MaxResults=limit)

    # Registration is asynchronous to discovery: poll until the upper bound shows all three.
    deadline = time.monotonic() + 120
    while True:
        everyone = {i["InstanceId"] for i in _discover(sd, 1000)["Instances"]}
        if everyone == registered or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert everyone == registered, (
        f"MaxResults=1000 returned {sorted(everyone)!r}, expected the three registered {sorted(registered)!r}"
    )

    for limit in (1, 2):
        ids = [i["InstanceId"] for i in _discover(sd, limit)["Instances"]]
        assert len(ids) == limit and len(set(ids)) == limit, (
            f"MaxResults={limit} returned {ids!r}, expected {limit} distinct instances"
        )
        assert set(ids) <= registered, f"MaxResults={limit} returned {ids!r}, outside {sorted(registered)!r}"

    over = _refusal(lambda: _discover(sd, 1001))
    assert over == (
        "ValidationException",
        "1 validation error detected: Value '1001' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 1000",
    ), f"MaxResults=1001 was refused with {over!r}"

    under = _refusal(lambda: _discover(sd_raw, 0))
    assert under == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxResults=0 was refused with {under!r}"

    # The refusals leave discovery intact: the default answer still holds all three.
    after = {i["InstanceId"] for i in sd.discover_instances(NamespaceName=ns_name, ServiceName=svc_name)["Instances"]}
    assert after == registered, f"after the refusals discovery returned {sorted(after)!r}, expected {sorted(registered)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
