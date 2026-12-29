"""gateway-task-definition-token-reused-with-other-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'gateway-task-definition-token-reused-with-other-name-rejected'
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


def _refusal(ctx, iw, request: dict):
    """The (code, message) a create is refused with; an unexpected success is deleted and raises."""
    try:
        made = iw.create_wireless_gateway_task_definition(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda i=made["Id"]: _delete_definition(iw, i))
    raise AssertionError("the create with a reused token and another name succeeded instead of being refused")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A client token already used for one task definition is refused with ConflictException when
    sent with a different name, creating nothing, while the same request under a new token succeeds.
    """
    iw, s3, iam = ctx.client("iotwireless"), ctx.client("s3"), ctx.client("iam")
    bucket, role_arn = _image_store(ctx, s3, iam)
    model = ctx.unique_name("sim2real-gw-model-")
    original_name = ctx.unique_name("sim2real-behav-iotw-tok-a-")
    other_name = ctx.unique_name("sim2real-behav-iotw-tok-b-")
    token = str(uuid.uuid4())

    def request(name: str, client_token: str) -> dict:
        return {
            "AutoCreateTasks": False,
            "Name": name,
            "ClientRequestToken": client_token,
            "Update": {
                "UpdateDataSource": f"s3://{bucket}/firmware/station-5.1.bin",
                "UpdateDataRole": role_arn,
                "LoRaWAN": {
                    "UpdateSignature": "ZmlybXdhcmUtNS4x",
                    "SigKeyCrc": 31337,
                    "CurrentVersion": {"PackageVersion": "5.0", "Model": model, "Station": "5.0"},
                    "UpdateVersion": {"PackageVersion": "5.1", "Model": model, "Station": "5.1"},
                },
            },
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }

    original = iw.create_wireless_gateway_task_definition(**request(original_name, token))
    ctx.on_cleanup(lambda i=original["Id"]: _delete_definition(iw, i))

    code, message = _refusal(ctx, iw, request(other_name, token))
    assert code == "ConflictException", f"reusing the token under another name gave {code!r}"
    expected = "Failed to Create Task Definition due to conflicting record with the same client request token"
    assert message == expected, f"conflict message was {message!r}"

    kept = _read_definition(iw, original["Id"])
    assert kept["Name"] == original_name, "the refused request renamed the definition that holds the token"

    control = iw.create_wireless_gateway_task_definition(**request(other_name, str(uuid.uuid4())))
    ctx.on_cleanup(lambda i=control["Id"]: _delete_definition(iw, i))
    assert control["Id"] != original["Id"], "a new token returned the id of the definition holding the old token"
    named = _read_definition(iw, control["Id"])
    assert named["Name"] == other_name, f"the control definition reads back as {named['Name']!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    want = {original["Id"], control["Id"]}
    ids = _ids_with_model(iw, model, deadline)
    while not want <= ids and time.monotonic() < deadline:
        time.sleep(2)
        ids = _ids_with_model(iw, model, deadline)
    assert ids == want, (
        f"{len(ids)} definition(s) carry this check's gateway model; expected the original and the control only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
