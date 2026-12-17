"""fleet-provisioning-into-missing-thing-group-rejected."""
from __future__ import annotations

import json
import os
import re
import ssl
import tempfile
import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fleet-provisioning-into-missing-thing-group-rejected"
GROUP = "fleet-provisioning"
SERVICES = ["greengrassv2", "iot"]

_REQUEST_ID = re.compile(r"Request ID: [0-9a-f-]+")

_REGISTRATION_ACTIONS = [
    "iot:AddThingToThingGroup",
    "iot:AttachPolicy",
    "iot:AttachPrincipalPolicy",
    "iot:AttachThingPrincipal",
    "iot:CreateCertificateFromCsr",
    "iot:CreateThing",
    "iot:DescribeCertificate",
    "iot:DescribeThing",
    "iot:DescribeThingGroup",
    "iot:DescribeThingType",
    "iot:GetPolicy",
    "iot:ListAttachedPolicies",
    "iot:ListPrincipalThings",
    "iot:ListThingGroupsForThing",
    "iot:ListThingPrincipals",
    "iot:RegisterThing",
    "iot:UpdateCertificate",
    "iot:UpdateThing",
    "iot:UpdateThingGroupsForThing",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 90.0, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _role(iam, ctx, service: str, actions: list[str]) -> str:
    """A role trusted by ``service`` with one inline allow for ``actions``; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-fp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"), "NoSuchEntity")
    )
    return arn


def _iot_policy(iot, ctx, prefix: str, statements: list[dict]) -> str:
    name = ctx.unique_name(prefix)
    iot.create_policy(
        policyName=name,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=name), "ResourceNotFoundException"))
    return name


def _retire_certificate(iot, cert_id: str) -> None:
    """Detach every policy and thing from a certificate, deactivate it and delete it."""
    arn = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]["certificateArn"]
    for policy in iot.list_attached_policies(target=arn, recursive=False)["policies"]:
        iot.detach_policy(policyName=policy["policyName"], target=arn)
    for thing in iot.list_principal_things(principal=arn)["things"]:
        iot.detach_thing_principal(thingName=thing, principal=arn)
    _wait_for(
        lambda: iot.list_principal_things(principal=arn)["things"],
        lambda things: not things,
        "the certificate's things detaching",
    )
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _delete_thing(iot, name: str) -> None:
    """Detach the thing's certificates, wait until none is attached, then delete it."""
    for principal in iot.list_thing_principals(thingName=name)["principals"]:
        iot.detach_thing_principal(thingName=name, principal=principal)
    _wait_for(
        lambda: iot.list_thing_principals(thingName=name)["principals"],
        lambda principals: not principals,
        "the thing's certificates detaching",
    )
    iot.delete_thing(thingName=name)


def _remove_deployment(gg, iot, deployment_id: str, job_id: str) -> None:
    """Cancel the deployment while it is ACTIVE, delete it, then delete its job if it remains."""
    try:
        status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _wait_for(
            lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
            lambda current: current == "CANCELED",
            "the deployment reaching CANCELED",
            budget_s=20.0,
        )
    gg.delete_deployment(deploymentId=deployment_id)
    try:
        job_status = iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if job_status != "DELETION_IN_PROGRESS":
        iot.delete_job(jobId=job_id, force=True)


class _Device:
    """An MQTT session over mutual TLS that runs request/response exchanges on reserved topics."""

    def __init__(self, ctx, host: str, port: int, cert_pem: str, key_pem: str, client_id: str):
        import paho.mqtt.client as mqtt

        self._mqtt = mqtt
        self._dir = tempfile.mkdtemp(prefix="sim2real-device-")
        cert_path = os.path.join(self._dir, "device.pem.crt")
        key_path = os.path.join(self._dir, "device.pem.key")
        with open(cert_path, "w") as fh:
            fh.write(cert_pem)
        with open(key_path, "w") as fh:
            fh.write(key_pem)
        tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        if isinstance(ctx.http_verify, str):
            tls.load_verify_locations(cafile=ctx.http_verify)
        elif ctx.http_verify is False:
            tls.check_hostname = False
            tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self._inbox: dict[str, list] = {}
        self._cond = threading.Condition()
        self._connected = threading.Event()
        self._connect_rc = None
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        client.tls_set_context(tls)
        client.on_connect = self._on_connect
        client.on_message = self._on_message
        client.on_subscribe = self._on_subscribe
        self._acked: dict[int, list] = {}
        self._client = client
        self._host, self._port = host, port

    def _on_connect(self, _c, _u, _flags, reason_code, _props):
        self._connect_rc = reason_code
        self._connected.set()

    def _on_subscribe(self, _c, _u, mid, reason_codes, _props):
        with self._cond:
            self._acked[mid] = list(reason_codes)
            self._cond.notify_all()

    def _on_message(self, _c, _u, msg):
        with self._cond:
            self._inbox.setdefault(msg.topic, []).append(json.loads(msg.payload.decode()))
            self._cond.notify_all()

    def connect(self) -> None:
        self._client.connect(self._host, self._port, keepalive=60)
        self._client.loop_start()
        assert self._connected.wait(30), "the MQTT CONNACK never arrived within 30s"
        assert not self._connect_rc.is_failure, f"the MQTT connect was refused: {self._connect_rc!r}"

    def request(self, topic: str, payload: dict, budget_s: float = 30.0) -> tuple[str, dict]:
        """Publish ``payload`` on ``topic``; return ("accepted"|"rejected", the answer)."""
        replies = {f"{topic}/accepted": "accepted", f"{topic}/rejected": "rejected"}
        pending = []
        for reply in replies:
            rc, mid = self._client.subscribe(reply, qos=1)
            assert rc == self._mqtt.MQTT_ERR_SUCCESS, f"subscribing to {reply!r} returned {rc!r}"
            pending.append(mid)
        # The answer is routed only to subscriptions the broker has acknowledged.
        with self._cond:
            acked = self._cond.wait_for(lambda: all(m in self._acked for m in pending), timeout=15)
        assert acked, f"the broker never acknowledged the subscriptions to {sorted(replies)!r}"
        refused = [rc for m in pending for rc in self._acked[m] if rc.is_failure]
        assert not refused, f"the broker refused a subscription: {refused!r}"
        info = self._client.publish(topic, json.dumps(payload), qos=1)
        info.wait_for_publish(timeout=15)
        deadline = time.monotonic() + budget_s
        with self._cond:
            while True:
                for reply, outcome in replies.items():
                    if self._inbox.get(reply):
                        return outcome, self._inbox[reply].pop(0)
                left = deadline - time.monotonic()
                assert left > 0, f"no answer on {sorted(replies)!r} within {budget_s:.0f}s"
                self._cond.wait(left)

    def close(self) -> None:
        self._client.disconnect()
        self._client.loop_stop()
        for name in os.listdir(self._dir):
            os.unlink(os.path.join(self._dir, name))
        os.rmdir(self._dir)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """A Greengrass deployment and a RegisterThing naming a thing group that does not exist are
    both refused and create nothing; once only that group exists, both succeed and the thing joins it.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/fleet-provisioning-setup.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/fleet-provision-api.html
    """
    import paho.mqtt.client  # noqa: F401  the device's MQTT session needs it

    iot = ctx.client("iot")
    iam = ctx.client("iam")
    gg = ctx.client("greengrassv2")
    region, account = ctx.region, ctx.account

    token_role_arn = _role(iam, ctx, "credentials.iot.amazonaws.com", ["s3:GetBucketLocation"])
    alias = ctx.unique_name("sim2real-xsvc-fp-alias-")
    alias_arn = iot.create_role_alias(
        roleAlias=alias, roleArn=token_role_arn, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["roleAliasArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_role_alias(roleAlias=alias), "ResourceNotFoundException"))
    partition = alias_arn.split(":")[1]

    thing_policy = _iot_policy(
        iot,
        ctx,
        "sim2real-xsvc-fp-core-",
        [
            {"Effect": "Allow", "Action": ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"], "Resource": "*"},
            {"Effect": "Allow", "Action": "iot:AssumeRoleWithCertificate", "Resource": alias_arn},
        ],
    )

    template = ctx.unique_name("sim2real-xsvc-fp-")
    provisioning_role_arn = _role(iam, ctx, "iot.amazonaws.com", _REGISTRATION_ACTIONS)
    body = {
        "Parameters": {
            "ThingName": {"Type": "String"},
            "ThingGroupName": {"Type": "String"},
            "AWS::IoT::Certificate::Id": {"Type": "String"},
        },
        "Resources": {
            "CoreThing": {
                "Type": "AWS::IoT::Thing",
                "OverrideSettings": {"AttributePayload": "REPLACE", "ThingGroups": "REPLACE", "ThingTypeName": "REPLACE"},
                "Properties": {
                    "AttributePayload": {},
                    "ThingGroups": [{"Ref": "ThingGroupName"}],
                    "ThingName": {"Ref": "ThingName"},
                },
            },
            "CorePolicy": {"Type": "AWS::IoT::Policy", "Properties": {"PolicyName": thing_policy}},
            "CoreCertificate": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "Active"},
            },
        },
    }
    # The provisioning role's trust propagates eventually; CreateProvisioningTemplate refuses it until then.
    for attempt in range(10):
        try:
            iot.create_provisioning_template(
                templateName=template,
                templateBody=json.dumps(body),
                provisioningRoleArn=provisioning_role_arn,
                enabled=True,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_provisioning_template(templateName=template), "ResourceNotFoundException")
    )

    base = f"arn:{partition}:iot:{region}:{account}"
    claim_policy = _iot_policy(
        iot,
        ctx,
        "sim2real-xsvc-fp-claim-",
        [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["iot:Publish", "iot:Receive"],
                "Resource": [
                    f"{base}:topic/$aws/certificates/create/*",
                    f"{base}:topic/$aws/provisioning-templates/{template}/provision/*",
                ],
            },
            {
                "Effect": "Allow",
                "Action": "iot:Subscribe",
                "Resource": [
                    f"{base}:topicfilter/$aws/certificates/create/*",
                    f"{base}:topicfilter/$aws/provisioning-templates/{template}/provision/*",
                ],
            },
        ],
    )
    claim = iot.create_keys_and_certificate(setAsActive=True)
    claim_id = claim["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, claim_id), "ResourceNotFoundException"))
    iot.attach_policy(policyName=claim_policy, target=claim["certificateArn"])

    data_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    host, port = ctx.endpoint_host(data_host, 8883)
    device_name = ctx.unique_name("sim2real-xsvc-fp-core-")
    device = _Device(ctx, host, port, claim["certificatePem"], claim["keyPair"]["PrivateKey"], device_name)
    ctx.on_cleanup(device.close)
    device.connect()
    provision_topic = f"$aws/provisioning-templates/{template}/provision/json"

    component = ctx.unique_name("sim2real-xsvc-fp-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "1.0.0",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo joined"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn), "ResourceNotFoundException"))
    _wait_for(
        lambda: gg.describe_component(arn=component_arn)["status"]["componentState"],
        lambda state: state in ("DEPLOYABLE", "FAILED"),
        "the component version becoming deployable",
    )

    group = ctx.unique_name("sim2real-xsvc-fp-group-")
    group_arn = f"{base}:thinggroup/{group}"
    deployment_name = ctx.unique_name("sim2real-xsvc-fp-dep-")

    def deploy():
        return gg.create_deployment(
            targetArn=group_arn,
            deploymentName=deployment_name,
            components={component: {"componentVersion": "1.0.0"}},
            tags={"sim2real": CHECK},
        )

    try:
        accepted = deploy()
    except ClientError as exc:
        deploy_refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _remove_deployment(gg, iot, accepted["deploymentId"], accepted.get("iotJobId", "")))
        raise AssertionError(f"a deployment to a missing thing group was accepted: {accepted!r}")
    assert deploy_refusal == (
        "ValidationException",
        "Invalid Input: Target not found",
    ), f"unexpected deployment refusal {deploy_refusal!r}"
    leftover = gg.list_deployments(targetArn=group_arn, historyFilter="ALL")["deployments"]
    assert leftover == [], f"the refused deployment should leave none for the target; found {len(leftover)}"

    outcome, issued = device.request("$aws/certificates/create/json", {})
    assert outcome == "accepted", f"CreateKeysAndCertificate over MQTT was rejected: {issued!r}"
    first_cert_id = issued["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, first_cert_id), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _delete_thing(iot, device_name), "ResourceNotFoundException"))

    outcome, refused = device.request(
        provision_topic,
        {
            "certificateOwnershipToken": issued["certificateOwnershipToken"],
            "parameters": {"ThingName": device_name, "ThingGroupName": group},
        },
    )
    assert outcome == "rejected", f"RegisterThing into a missing thing group was accepted: {refused!r}"
    masked = _REQUEST_ID.sub("Request ID: <id>", refused["errorMessage"])
    got = (refused["statusCode"], refused["errorCode"], masked)
    assert got == (
        400,
        "ProvisioningFailed",
        f"Register thing workflow execution terminates due to: ThingGroup {account}:{group} not found. "
        "(Service: AWSIot; Status Code: 400; Error Code: ResourceRegistrationFailureException; "
        "Request ID: <id>; Proxy: null)",
    ), f"unexpected rejection {got!r}"
    assert _error(lambda: iot.describe_thing(thingName=device_name)) == (
        "ResourceNotFoundException",
        f"Thing {account}:{device_name} not found.",
    ), "the rejected registration should leave no thing behind"
    first_status = iot.describe_certificate(certificateId=first_cert_id)["certificateDescription"]["status"]
    assert first_status == "PENDING_ACTIVATION", (
        f"the rejected registration should not activate the issued certificate, got {first_status!r}"
    )

    # The restore changes one thing: the named thing group now exists.
    created_group_arn = iot.create_thing_group(thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}])[
        "thingGroupArn"
    ]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    assert created_group_arn == group_arn, "the created group's ARN should be the one both refusals named"

    outcome, issued = device.request("$aws/certificates/create/json", {})
    assert outcome == "accepted", f"CreateKeysAndCertificate over MQTT was rejected: {issued!r}"
    second_cert_id = issued["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, second_cert_id), "ResourceNotFoundException"))
    outcome, registered = device.request(
        provision_topic,
        {
            "certificateOwnershipToken": issued["certificateOwnershipToken"],
            "parameters": {"ThingName": device_name, "ThingGroupName": group},
        },
    )
    assert outcome == "accepted", f"RegisterThing into the now existing group was rejected: {registered!r}"
    assert registered["thingName"] == device_name, f"RegisterThing named {registered.get('thingName')!r}"

    second_cert = iot.describe_certificate(certificateId=second_cert_id)["certificateDescription"]
    principals = iot.list_thing_principals(thingName=device_name)["principals"]
    assert principals == [second_cert["certificateArn"]], (
        f"the thing should hold only the certificate of the accepted registration; principals={len(principals)}"
    )
    groups = [g["groupName"] for g in iot.list_thing_groups_for_thing(thingName=device_name)["thingGroups"]]
    assert groups == [group], f"the accepted registration should place the thing in the group, got {groups!r}"

    created = deploy()
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _remove_deployment(gg, iot, deployment_id, job_id))
    execution = _wait_for(
        lambda: _job_execution(iot, job_id, device_name),
        lambda found: found is not None,
        "the group's deployment job reaching the provisioned thing",
        budget_s=180.0,
    )
    assert execution["status"] == "QUEUED", f"the group deployment's job is {execution['status']!r}, not QUEUED"


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _job_execution(iot, job_id: str, thing: str):
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
