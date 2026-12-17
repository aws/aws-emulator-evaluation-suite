"""application-configuration-document-without-a-schema-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-configuration-document-without-a-schema-rejected"
GROUP = "ssm-document-source"
SERVICES = ["appconfig", "ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

_SCHEMA = json.dumps({
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "properties": {"retries": {"type": "integer", "minimum": 0}},
    "required": ["retries"],
    "additionalProperties": False,
})
_SETTINGS = json.dumps({"retries": 3})
_VIOLATING = json.dumps({"retries": -1})

_APPCONFIG_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _document_gone(ssm, name: str) -> bool:
    """True when DescribeDocument reports ``name`` does not exist; any other refusal raises."""
    try:
        ssm.describe_document(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidDocument" and "does not exist" in err["Message"]:
            return True
        raise
    return False


def _delete_document(ssm, name: str, *, force: bool = False, budget_s: float = 90.0):
    """Teardown deleting document ``name`` when it exists and waiting until it reads absent; a
    schema document takes ``force``."""

    def run_delete() -> None:
        if _document_gone(ssm, name):
            return
        ssm.delete_document(Name=name, Force=force)
        deadline = time.monotonic() + budget_s
        while not _document_gone(ssm, name):
            if time.monotonic() > deadline:
                raise AssertionError(f"document {name} still exists {budget_s}s after its delete")
            time.sleep(2)

    return run_delete


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ApplicationConfiguration document naming no ApplicationConfigurationSchema is refused and
    never created; one requiring a schema is created, and AppConfig validates its conforming
    version while refusing a version that violates that schema.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    ssm = ctx.client("ssm")
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    tagmap = {"sim2real": CHECK}

    schema = ctx.unique_name("sim2real-xsvc-acs-")
    ssm.create_document(Name=schema, Content=_SCHEMA, DocumentType="ApplicationConfigurationSchema",
                        DocumentFormat="JSON", Tags=_LABEL)
    ctx.on_cleanup(_delete_document(ssm, schema, force=True))

    doc = ctx.unique_name("sim2real-xsvc-acd-")
    # The schema stays until the document requiring it reads absent.
    ctx.on_cleanup(_delete_document(ssm, doc), holds_earlier=True)
    got = _refusal(lambda: ssm.create_document(
        Name=doc, Content=_SETTINGS, DocumentType="ApplicationConfiguration",
        DocumentFormat="JSON", Tags=_LABEL,
    ))
    assert got == (
        "ValidationException",
        "DocumentRequires cannot be empty when creating a document of type ApplicationConfiguration",
    ), (
        f"an ApplicationConfiguration document with no schema returned {got!r}"
    )
    assert _document_gone(ssm, doc), "the refused ApplicationConfiguration document reads back"

    made = ssm.create_document(
        Name=doc, Content=_SETTINGS, DocumentType="ApplicationConfiguration",
        DocumentFormat="JSON", Requires=[{"Name": schema, "Version": "1"}], Tags=_LABEL,
    )["DocumentDescription"]
    assert (made["DocumentType"], made["DocumentVersion"]) == ("ApplicationConfiguration", "1"), (
        f"the document requiring the schema was created as {made['DocumentType']!r} "
        f"version {made['DocumentVersion']!r}"
    )
    bad = _refusal(lambda: ssm.update_document(Name=doc, Content=_VIOLATING,
                                               DocumentVersion="$LATEST", DocumentFormat="JSON"))
    assert bad == (
        "InvalidDocumentContent",
        '[message: "numeric instance is lower than the required minimum (minimum: 0, found: -1)"'
        " - parent node: /retries]",
    ), f"updating the document with content violating its schema returned {bad!r}"
    latest = ssm.describe_document(Name=doc)["Document"]["LatestVersion"]
    assert latest == "1", f"after the refused update the document's latest version is {latest!r}"

    role = ctx.unique_name("sim2real-xsvc-acr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_APPCONFIG_TRUST,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    arns = [f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{n}" for n in (doc, schema)]
    iam.put_role_policy(RoleName=role, PolicyName="read-document", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:GetDocument", "Resource": arns}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="read-document"),
                             "NoSuchEntity"))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-aca-"), Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    profile = None
    for attempt in range(8):
        try:
            profile = ac.create_configuration_profile(
                ApplicationId=app, Name="document-profile", LocationUri=f"ssm-document://{doc}",
                RetrievalRoleArn=role_arn, Tags=tagmap,
            )["Id"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by AppConfig.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    def validate(version: str):
        return ac.validate_configuration(ApplicationId=app, ConfigurationProfileId=profile,
                                         ConfigurationVersion=version)

    status = None
    for attempt in range(8):
        try:
            status = validate("1")["ResponseMetadata"]["HTTPStatusCode"]
            break
        except ClientError as exc:
            # The role's inline policy can take a moment to apply to AppConfig's read.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert status == 204, f"AppConfig validating version 1 answered {status}"

    refused = _refusal(lambda: validate("2"))
    assert refused == (
        "ResourceNotFoundException", f"Document ssm-document://{doc}, version 2 not found",
    ), (
        f"AppConfig validating the never-stored version 2 returned {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
