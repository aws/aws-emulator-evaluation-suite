"""gateway-task-definition-token-replay-returns-same-definition."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'gateway-task-definition-token-replay-returns-same-definition'
GROUP = 'idempotency'
SERVICES = ['iotwireless']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_definition(iw, definition_id: str) -> None:
    """Delete a task definition and read until it is gone, so its role and bucket outlive it."""
    try:
        iw.delete_wireless_gateway_task_definition(Id=definition_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(10):
        try:
            iw.get_wireless_gateway_task_definition(Id=definition_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("a deleted task definition was still readable after ten reads")


def _read_definition(iw, definition_id: str) -> dict:
    """GetWirelessGatewayTaskDefinition, read again while a definition just created is not yet visible."""
    for attempt in range(9):
        try:
            return iw.get_wireless_gateway_task_definition(Id=definition_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))
    return iw.get_wireless_gateway_task_definition(Id=definition_id)


def _image_store(ctx, s3, iam):
    """A bucket for gateway images and a role iotwireless may assume to read them; returns the role ARN."""
    bucket = ctx.unique_name("sim2real-behav-iotw-img-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role_name = ctx.unique_name("sim2real-behav-iotw-img-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "iotwireless.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                    "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="read-images", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-images"),
                             "NoSuchEntity"))
    return bucket, role_arn


def _ids_with_model(iw, model: str, deadline: float) -> set:
    """Ids of every UPDATE task definition whose current gateway model is ``model``, all pages read."""
    found, token = set(), None
    while time.monotonic() < deadline:
        page = iw.list_wireless_gateway_task_definitions(
            TaskDefinitionType="UPDATE", MaxResults=50, **({"NextToken": token} if token else {}))
        for entry in page.get("TaskDefinitions", []):
            if entry.get("LoRaWAN", {}).get("CurrentVersion", {}).get("Model") == model:
                found.add(entry["Id"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("listing task definitions did not reach its last page before the deadline")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateWirelessGatewayTaskDefinition with the same client token and identical
    parameters returns the first definition's id and ARN, and only one definition exists.
    """
    iw, s3, iam = ctx.client("iotwireless"), ctx.client("s3"), ctx.client("iam")
    bucket, role_arn = _image_store(ctx, s3, iam)
    model = ctx.unique_name("sim2real-gw-model-")
    name = ctx.unique_name("sim2real-behav-iotw-replay-")
    request = {
        "AutoCreateTasks": False,
        "Name": name,
        "ClientRequestToken": str(uuid.uuid4()),
        "Update": {
            "UpdateDataSource": f"s3://{bucket}/station/2.4.0.bin",
            "UpdateDataRole": role_arn,
            "LoRaWAN": {
                "UpdateSignature": "c3RhdGlvbi0yLjQuMA==",
                "SigKeyCrc": 90210,
                "CurrentVersion": {"PackageVersion": "2.3.0", "Model": model, "Station": "2.3.0"},
                "UpdateVersion": {"PackageVersion": "2.4.0", "Model": model, "Station": "2.4.0"},
            },
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    first = iw.create_wireless_gateway_task_definition(**request)
    ctx.on_cleanup(lambda i=first["Id"]: _delete_definition(iw, i))
    replay = iw.create_wireless_gateway_task_definition(**request)
    if replay["Id"] != first["Id"]:
        ctx.on_cleanup(lambda i=replay["Id"]: _delete_definition(iw, i))
    assert replay["Id"] == first["Id"], (
        "the replayed request returned a different definition id than the first request"
    )
    assert replay["Arn"] == first["Arn"], "the replayed request returned an ARN other than the first one"
    assert first["Arn"].endswith(f":WirelessGatewayTaskDefinition/{first['Id']}"), (
        "the definition ARN does not end with its own id"
    )

    stored = _read_definition(iw, first["Id"])
    assert stored["Name"] == name, f"the definition is named {stored['Name']!r}, expected the generated name"
    lorawan = stored["Update"]["LoRaWAN"]
    assert lorawan["UpdateVersion"]["PackageVersion"] == "2.4.0", (
        f"stored update version is {lorawan['UpdateVersion']!r}"
    )

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    ids = _ids_with_model(iw, model, deadline)
    while first["Id"] not in ids and time.monotonic() < deadline:
        time.sleep(2)
        ids = _ids_with_model(iw, model, deadline)
    assert ids == {first["Id"]}, (
        f"{len(ids)} definition(s) carry this check's gateway model; expected exactly the first one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
