"""cluster-default-namespace-new-name-provisions-cloud-map-http-namespace."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-default-namespace-new-name-provisions-cloud-map-http-namespace"
GROUP = "service-connect-defaults"
SERVICES = ["ecs", "servicediscovery"]

_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


def _until(read, done, what: str, budget_s: float = 180.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _namespace_ids_named(sd, name: str) -> list[str]:
    pages = sd.get_paginator("list_namespaces").paginate(
        Filters=[{"Name": "NAME", "Values": [name], "Condition": "EQ"}]
    )
    return sorted(ns["Id"] for page in pages for ns in page["Namespaces"] if ns["Name"] == name)


def _remove_namespaces_named(sd, name: str) -> None:
    """Delete every Cloud Map namespace with ``name`` and wait for each delete to finish."""
    for ns_id in _namespace_ids_named(sd, name):
        try:
            op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                continue
            raise
        op = _until(
            lambda o=op_id: sd.get_operation(OperationId=o)["Operation"],
            lambda o: o["Status"] in ("SUCCESS", "FAIL"),
            f"namespace {ns_id} deletion",
        )
        if op["Status"] != "SUCCESS":
            raise AssertionError(f"deleting namespace {ns_id} ended {op['Status']}: {op.get('ErrorMessage')!r}")


def _remove_cluster(ecs, name: str) -> None:
    """Delete the cluster, waiting out a Service Connect attachment still settling, then read it INACTIVE."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "UpdateInProgressException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    _until(
        lambda: ecs.describe_clusters(clusters=[name])["clusters"],
        lambda found: all(c["status"] == "INACTIVE" for c in found),
        f"cluster {name} to read INACTIVE",
    )


def _settled(ecs, name: str) -> dict:
    """The cluster once it is ACTIVE with every Service Connect attachment ATTACHED."""
    return _until(
        lambda: ecs.describe_clusters(clusters=[name], include=["ATTACHMENTS"])["clusters"][0],
        lambda c: c["status"] == "ACTIVE"
        and all(a["status"] == "ATTACHED" for a in c.get("attachments", []) if a["type"] == "sc"),
        f"cluster {name} to be ACTIVE with its Service Connect attachment ATTACHED",
    )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster default namespace naming no existing namespace makes ECS create a Cloud Map HTTP
    namespace of that name; the cluster settles ACTIVE, and clearing the default leaves it in Cloud Map.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ClusterServiceConnectDefaultsRequest.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/create-service-connect.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-concepts.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    ns_name = ctx.unique_name("sim2real-xsvc-scnew-")
    cluster = ctx.unique_name("sim2real-xsvc-scnew-cl-")

    assert _namespace_ids_named(sd, ns_name) == [], f"a namespace named {ns_name!r} exists before the cluster"
    # ECS, not the check, creates this namespace; its delete runs once the cluster is gone.
    ctx.on_cleanup(lambda n=ns_name: _remove_namespaces_named(sd, n))
    made = ecs.create_cluster(
        clusterName=cluster, serviceConnectDefaults={"namespace": ns_name}, tags=_ECS_TAGS
    )["cluster"]
    ctx.on_cleanup(lambda c=cluster: _remove_cluster(ecs, c))
    assert made["status"] in ("PROVISIONING", "ACTIVE"), f"CreateCluster answered status {made['status']!r}"
    ns_arn = made["serviceConnectDefaults"]["namespace"]
    prefix = f"arn:aws:servicediscovery:{ctx.region}:{ctx.account}:namespace/"
    assert ns_arn.startswith(prefix), f"the cluster names namespace {ns_arn!r}, not a Cloud Map namespace ARN here"
    ns_id = ns_arn[len(prefix):]

    settled = _settled(ecs, cluster)
    assert settled["serviceConnectDefaults"]["namespace"] == ns_arn, (
        f"DescribeClusters names namespace {settled['serviceConnectDefaults']!r}; CreateCluster named {ns_arn!r}"
    )

    namespace = _until(
        lambda: _namespace_ids_named(sd, ns_name), lambda ids: ids != [], f"namespace {ns_name} in Cloud Map"
    )
    assert namespace == [ns_id], f"Cloud Map lists namespaces {namespace!r} named {ns_name!r}; expected only {ns_id!r}"
    got = sd.get_namespace(Id=ns_id)["Namespace"]
    assert (got["Name"], got["Type"], got["Arn"]) == (ns_name, "HTTP", ns_arn), (
        f"Cloud Map reads the namespace as {got['Name']!r} of type {got['Type']!r} at {got['Arn']!r}; "
        f"expected {ns_name!r} of type 'HTTP' at the cluster's ARN"
    )

    ecs.update_cluster(cluster=cluster, serviceConnectDefaults={"namespace": ""})
    cleared = _until(
        lambda: ecs.describe_clusters(clusters=[cluster])["clusters"][0],
        lambda c: not c.get("serviceConnectDefaults"),
        f"cluster {cluster} to drop its default namespace",
    )
    assert cleared["status"] == "ACTIVE", f"the cluster read {cleared['status']!r} after its default was cleared"
    kept = sd.get_namespace(Id=ns_id)["Namespace"]
    assert (kept["Name"], kept["Type"]) == (ns_name, "HTTP"), (
        f"after the cluster dropped it, Cloud Map reads the namespace as {kept['Name']!r} {kept['Type']!r}"
    )
    assert _namespace_ids_named(sd, ns_name) == [ns_id], "the namespace left Cloud Map's listing with the cluster default"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
