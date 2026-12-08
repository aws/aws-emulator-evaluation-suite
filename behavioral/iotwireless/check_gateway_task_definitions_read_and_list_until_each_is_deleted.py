"""gateway-task-definitions-read-and-list-until-each-is-deleted."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-task-definitions-read-and-list-until-each-is-deleted"
GROUP = "gateway-task-definition-lifecycle"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_FIRMWARE_KEY = "gateway/station-update.bin"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(iotw) -> dict:
    """Every UPDATE task definition in the Region, keyed by Id, across all pages."""
    found: dict = {}
    kwargs: dict = {"TaskDefinitionType": "UPDATE", "MaxResults": 100}
    while True:
        page = iotw.list_wireless_gateway_task_definitions(**kwargs)
        for entry in page.get("TaskDefinitions", []):
            found[entry["Id"]] = entry
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _poll_listing(ctx, iotw, done, what: str) -> dict:
    """Re-list until ``done(listing)`` holds; raises naming ``what`` when time runs out."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        listing = _listed(iotw)
        if done(listing):
            return listing
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; listed ids were {sorted(listing)!r}")
        time.sleep(2)


def _version(package: str) -> dict:
    return {"PackageVersion": package, "Model": "lorawan-gw-model-a", "Station": "2.0.6"}


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two gateway update task definitions read back and list with their versions; deleting
    one makes only it unreadable, unlisted and undeletable while the other stays intact.
    """
    iotw = ctx.client("iotwireless")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-gwtd-fw-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_FIRMWARE_KEY, Body=b"station firmware image 2.0\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_FIRMWARE_KEY), "NoSuchBucket"))

    role_name = ctx.unique_name("sim2real-gwtd-read-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "iotwireless.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="read-firmware",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                           "Resource": f"arn:aws:s3:::{bucket}/{_FIRMWARE_KEY}"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-firmware"), "NoSuchEntity"
    ))

    source = f"s3://{bucket}/{_FIRMWARE_KEY}"
    specs = {
        "first": ("1.0.0", "2.0.0", 3735928559),
        "second": ("1.1.0", "2.1.0", 305419896),
    }
    created: dict = {}
    for label, (current, target, crc) in specs.items():
        name = ctx.unique_name(f"sim2real-gwtd-{label}-")
        out = iotw.create_wireless_gateway_task_definition(
            AutoCreateTasks=False,
            Name=name,
            Update={
                "UpdateDataSource": source,
                "UpdateDataRole": role_arn,
                "LoRaWAN": {
                    "UpdateSignature": f"gateway-signature-{label}",
                    "SigKeyCrc": crc,
                    "CurrentVersion": _version(current),
                    "UpdateVersion": _version(target),
                },
            },
            ClientRequestToken=str(uuid.uuid4()),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        task_id = out["Id"]
        ctx.on_cleanup(_teardown(
            lambda i=task_id: iotw.delete_wireless_gateway_task_definition(Id=i),
            "ResourceNotFoundException",
        ))
        assert _UUID.match(task_id), f"task definition Id is not a UUID: {task_id!r}"
        want_arn = f"arn:aws:iotwireless:{ctx.region}:{ctx.account}:WirelessGatewayTaskDefinition/{task_id}"
        assert out["Arn"] == want_arn, f"create returned Arn {out['Arn']!r}, expected {want_arn!r}"
        created[label] = (task_id, name, current, target, crc)

    first_id, second_id = created["first"][0], created["second"][0]
    assert first_id != second_id, "two creates returned the same task definition Id"

    for label, (task_id, name, current, target, crc) in created.items():
        got = iotw.get_wireless_gateway_task_definition(Id=task_id)
        assert got["Name"] == name, f"{label}: Get returned Name {got['Name']!r}, expected {name!r}"
        assert got["AutoCreateTasks"] is False, f"{label}: AutoCreateTasks read back {got['AutoCreateTasks']!r}"
        assert got["Arn"].endswith(f":WirelessGatewayTaskDefinition/{task_id}"), (
            f"{label}: Get returned Arn {got['Arn']!r} for Id {task_id!r}"
        )
        update = got["Update"]
        assert update["UpdateDataSource"] == source, f"{label}: UpdateDataSource read back {update['UpdateDataSource']!r}"
        assert update["UpdateDataRole"] == role_arn, f"{label}: UpdateDataRole read back {update['UpdateDataRole']!r}"
        lora = update["LoRaWAN"]
        assert lora["CurrentVersion"] == _version(current), f"{label}: CurrentVersion read back {lora['CurrentVersion']!r}"
        assert lora["UpdateVersion"] == _version(target), f"{label}: UpdateVersion read back {lora['UpdateVersion']!r}"
        assert lora["SigKeyCrc"] == crc, f"{label}: SigKeyCrc read back {lora['SigKeyCrc']!r}, expected {crc}"
        assert lora["UpdateSignature"] == f"gateway-signature-{label}", (
            f"{label}: UpdateSignature read back {lora['UpdateSignature']!r}"
        )

    listing = _poll_listing(
        ctx, iotw, lambda found: first_id in found and second_id in found,
        "ListWirelessGatewayTaskDefinitions never showed both created task definitions",
    )
    for label, (task_id, _name, current, target, _crc) in created.items():
        entry = listing[task_id]
        assert entry["Arn"].endswith(f":WirelessGatewayTaskDefinition/{task_id}"), (
            f"{label}: listed Arn {entry['Arn']!r} for Id {task_id!r}"
        )
        assert entry["LoRaWAN"] == {"CurrentVersion": _version(current), "UpdateVersion": _version(target)}, (
            f"{label}: listed LoRaWAN versions were {entry['LoRaWAN']!r}"
        )

    deleted = iotw.delete_wireless_gateway_task_definition(Id=first_id)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteWirelessGatewayTaskDefinition answered HTTP {deleted['ResponseMetadata']['HTTPStatusCode']}"
    )

    # The message names the deleted Id; it is masked so only the fixed wording is graded.
    gone = (
        "ResourceNotFoundException",
        "Cannot complete the step because resource is not found, with resource type "
        "WirelessGatewayTaskDefinition, resource Id <id>",
    )
    code, message = _error(lambda: iotw.get_wireless_gateway_task_definition(Id=first_id))
    got = (code, message.replace(first_id, "<id>"))
    assert got == gone, f"Get on the deleted task definition answered {got!r}, expected {gone!r}"
    code, message = _error(lambda: iotw.delete_wireless_gateway_task_definition(Id=first_id))
    got = (code, message.replace(first_id, "<id>"))
    assert got == gone, f"a second Delete answered {got!r}, expected {gone!r}"

    listing = _poll_listing(
        ctx, iotw, lambda found: first_id not in found,
        "the deleted task definition still appeared in ListWirelessGatewayTaskDefinitions",
    )
    assert second_id in listing, "deleting one task definition removed the other from the listing"
    survivor = iotw.get_wireless_gateway_task_definition(Id=second_id)
    assert survivor["Name"] == created["second"][1], (
        f"the remaining task definition reads back Name {survivor['Name']!r}"
    )
    assert survivor["Update"]["LoRaWAN"]["UpdateVersion"] == _version("2.1.0"), (
        f"the remaining task definition's UpdateVersion is {survivor['Update']['LoRaWAN']['UpdateVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
