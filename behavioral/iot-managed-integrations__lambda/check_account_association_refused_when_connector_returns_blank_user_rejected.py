"""account-association-refused-when-connector-returns-blank-user-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-association-refused-when-connector-returns-blank-user-rejected"
GROUP = "error-propagation"
SERVICES = ["iot-managed-integrations", "lambda"]

# Managed integrations answers only in eu-west-1 and ca-central-1, so the connector's function
# and secret live in the same Region as the service calls.
REGION = "eu-west-1"

_HANDLER = '''
import os


def handler(event, context):
    operation = (event.get("payload") or {}).get("operationName")
    body = {"responseMessage": "handled " + str(operation)}
    if operation == "AWS.ActivateUser":
        body["userId"] = os.environ["ACTIVATED_USER"]
    return {"header": {"responseCode": 200}, "payload": body}
'''


# Identifier shapes the service model declares for the ids the create calls return.
_CONNECTOR_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ASSOCIATION_ID = re.compile(r"[0-9A-Za-z]{1,64}")


def _assert_id(value, shape: re.Pattern, what: str) -> None:
    assert isinstance(value, str) and shape.fullmatch(value), (
        f"{what} {value!r} does not match {shape.pattern}"
    )


def _assert_arn(value, pattern: str, what: str) -> None:
    """The ARN a create call returned names the resource the check sent, in its documented form."""
    _assert_id(value, re.compile(pattern), what)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _undo(call, *gone_codes: str):
    """A teardown for ``call`` that tolerates only the resource's not-found codes."""

    def run() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("activate.py", _HANDLER)
    return buf.getvalue()


def _settled(lam, name: str) -> None:
    """Wait until the function is Active and its last configuration update has applied."""
    deadline = time.monotonic() + 90
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus", "Successful") == "Successful":
            return
        assert conf["State"] in ("Pending", "Active"), f"function state {conf['State']!r}"
        assert conf.get("LastUpdateStatus") != "Failed", "function configuration update failed"
        assert time.monotonic() < deadline, f"function not settled after 90 s: {conf['State']!r}"
        time.sleep(1)


def _function(ctx, lam, iam, name: str) -> str:
    """A connector function, with a role that has no permissions, answering ActivateUser blank."""
    role = ctx.unique_name("sim2real-xsvc-mi-act-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _assert_arn(role_arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}",
                "CreateRole Arn")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="activate.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=15, MemorySize=128,
                Environment={"Variables": {"ACTIVATED_USER": ""}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a just-created role until it can assume it.
            err = exc.response["Error"]
            if attempt == 9 or "assumed" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    _assert_arn(
        arn, rf"arn:[^:]+:lambda:{re.escape(REGION)}:{ctx.account}:function:{re.escape(name)}",
        "CreateFunction FunctionArn",
    )
    _settled(lam, name)
    lam.add_permission(
        FunctionName=name, StatementId="mi-connector-invoke", Action="lambda:InvokeFunction",
        Principal="iotmanagedintegrations.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _drop_associations(iot, destination: str) -> None:
    """Delete every account association recorded on the destination."""
    for item in iot.list_account_associations(ConnectorDestinationId=destination)["Items"]:
        _undo(lambda a=item["AccountAssociationId"]: iot.delete_account_association(
            AccountAssociationId=a), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateAccountAssociation is refused while the connector function answers ActivateUser
    with a blank userId, records nothing, and succeeds once the function returns a user."""
    iot = ctx.client("iot-managed-integrations", region=REGION)
    lam = ctx.client("lambda", region=REGION)
    secrets = ctx.client("secretsmanager", region=REGION)
    iam = ctx.client("iam")

    fn = ctx.unique_name("sim2real-xsvc-mi-act-")
    fn_arn = _function(ctx, lam, iam, fn)

    connector = iot.create_cloud_connector(
        Name=ctx.unique_name("sim2real-xsvc-act-"), EndpointConfig={"lambda": {"arn": fn_arn}},
    )["Id"]
    ctx.on_cleanup(_undo(lambda: iot.delete_cloud_connector(Identifier=connector),
                         "ResourceNotFoundException"))
    _assert_id(connector, _CONNECTOR_ID, "CreateCloudConnector Id")

    secret_name = ctx.unique_name("sim2real-xsvc-act-cred-")
    secret = secrets.create_secret(
        Name=secret_name, SecretString="token-for-end-user",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(
        lambda: secrets.delete_secret(SecretId=secret["ARN"], ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    # Secrets Manager appends a hyphen and six random characters to the secret's name.
    _assert_arn(secret["ARN"],
                rf"arn:[^:]+:secretsmanager:{re.escape(REGION)}:{ctx.account}:secret:"
                rf"{re.escape(secret_name)}-[A-Za-z0-9]{{6}}",
                "CreateSecret ARN")

    destination = iot.create_connector_destination(
        Name=ctx.unique_name("sim2real-xsvc-act-"), CloudConnectorId=connector,
        AuthConfig={"GeneralAuthorization": [{
            "AuthMaterialName": "token",
            "SecretsManager": {"arn": secret["ARN"], "versionId": secret["VersionId"]},
        }]},
    )["Id"]
    ctx.on_cleanup(_undo(lambda: iot.delete_connector_destination(Identifier=destination),
                         "ResourceNotFoundException"))
    _assert_id(destination, _CONNECTOR_ID, "CreateConnectorDestination Id")

    def associate():
        return iot.create_account_association(
            ConnectorDestinationId=destination, GeneralAuthorization={"AuthMaterialName": "token"},
        )

    # Should the refused create be accepted, its association is still removed before the destination.
    ctx.on_cleanup(lambda: _drop_associations(iot, destination))
    code, message = _refusal(associate)
    assert (code, message) == (
        "ConflictException", "ActivateUser on the connector returned a blank userId."
    ), f"association with a blank activated user: got {(code, message)!r}"
    left = iot.list_account_associations(ConnectorDestinationId=destination)["Items"]
    assert left == [], f"the refused association left {len(left)} record(s) on the destination"

    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"ACTIVATED_USER": ctx.unique_name("user-")}},
    )
    _settled(lam, fn)

    created = associate()
    association = created["AccountAssociationId"]
    ctx.on_cleanup(_undo(
        lambda: iot.delete_account_association(AccountAssociationId=association),
        "ResourceNotFoundException"))
    _assert_id(association, _ASSOCIATION_ID, "CreateAccountAssociation AccountAssociationId")
    assert created["AssociationState"] == "ASSOCIATION_SUCCEEDED", (
        f"association after the function returns a user: {created['AssociationState']!r}"
    )
    read = iot.get_account_association(AccountAssociationId=association)
    assert read["AssociationState"] == "ASSOCIATION_SUCCEEDED", (
        f"GetAccountAssociation state {read['AssociationState']!r}"
    )
    assert read["ConnectorDestinationId"] == destination, "association names another destination"
    listed = iot.list_account_associations(ConnectorDestinationId=destination)["Items"]
    assert [i["AccountAssociationId"] for i in listed] == [association], (
        f"destination lists {len(listed)} association(s), expected exactly the created one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
