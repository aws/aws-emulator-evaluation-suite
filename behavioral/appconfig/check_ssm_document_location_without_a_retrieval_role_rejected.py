"""ssm-document-location-without-a-retrieval-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-document-location-without-a-retrieval-role-rejected"
GROUP = "configuration-source"
SERVICES = ["appconfig"]

_OWNER_TAG = {"sim2real": "document-source-role-required"}
_TAG_LIST = [{"Key": "sim2real", "Value": "document-source-role-required"}]
_APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "properties": {"mode": {"type": "string"}},
    "required": ["mode"],
    "additionalProperties": False,
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn):
    """What the service refused ``fn`` with, as (code, message); acceptance is an error."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"no refusal: profile {reply.get('Id')!r} exists now")


def _configuration_document(ctx, ssm, name):
    """An ApplicationConfiguration document of the check's own, bound to a schema it also owns."""
    schema_name = f"{name}-schema"
    ssm.create_document(
        Name=schema_name,
        Content=json.dumps(_SCHEMA),
        DocumentType="ApplicationConfigurationSchema",
        DocumentFormat="JSON",
        Tags=_TAG_LIST,
    )
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_document(Name=schema_name, Force=True), "InvalidDocument")
    )
    ssm.create_document(
        Name=name,
        Content=json.dumps({"mode": "steady"}),
        DocumentType="ApplicationConfiguration",
        DocumentFormat="JSON",
        Requires=[{"Name": schema_name, "Version": "1"}],
        Tags=_TAG_LIST,
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))


def _document_reader(ctx, iam, document_arn_of):
    """A role trusted by AppConfig that may only GetDocument the one document."""
    role_name = ctx.unique_name("sim2real-docrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "appconfig.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG_LIST
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        "CreateRole answered an ARN other than this account's role of the name sent"
    )
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "ssm:GetDocument",
                "Resource": document_arn_of(role_arn.split(":")[1]),
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="get-one-document", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="get-one-document"),
            "NoSuchEntity",
        )
    )
    return role_arn


def _create_when_role_usable(ac, ctx, **request):
    """CreateConfigurationProfile, retried a bounded number of times while the new role is not assumable."""
    backoff = 2.0
    for attempt in range(8):
        try:
            return ac.create_configuration_profile(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            not_yet = err["Code"] == "BadRequestException" and "assume" in (err.get("Message") or "").lower()
            if not not_yet or attempt == 7 or (ctx.time_left() or 900.0) < backoff + 10:
                raise
        time.sleep(backoff)
        backoff = min(backoff * 2, 15.0)
    raise AssertionError("the bounded retries ended without an answer")


def _remove_application(ac, app_id):
    """Delete every profile still under the application, then the application."""
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    for item in [i for p in pages for i in p["Items"]]:
        ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=item["Id"], DeletionProtectionCheck="BYPASS"
        )
    ac.delete_application(ApplicationId=app_id)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An ssm-document:// profile without a RetrievalRoleArn is refused with BadRequestException
    naming its URI; the identical request naming a role allowed to read the document is created, as
    is a role-less codepipeline:// profile under the same application.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-iam-role.html
    """
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    document = ctx.unique_name("sim2real-docrole-doc-")
    _configuration_document(ctx, ssm, document)
    role_arn = _document_reader(
        ctx, iam, lambda partition: f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:document/{document}"
    )

    app_id = ac.create_application(
        Name=ctx.unique_name("sim2real-docrole-app-"), Tags=_OWNER_TAG
    )["Id"]
    assert _APPCONFIG_ID.fullmatch(app_id), f"CreateApplication answered Id {app_id!r}, not 4-7 [a-z0-9]"
    ctx.on_cleanup(
        _teardown(lambda: _remove_application(ac, app_id), "ResourceNotFoundException")
    )

    document_uri = f"ssm-document://{document}"
    rejected_name = ctx.unique_name("sim2real-docrole-no-")
    answer = _denial(
        lambda: ac.create_configuration_profile(
            ApplicationId=app_id,
            Name=rejected_name,
            LocationUri=document_uri,
            Type="AWS.Freeform",
            Tags=_OWNER_TAG,
        )
    )
    expected = (
        "BadRequestException",
        "1 validation error detected: Value null at 'retrievalRoleArn' failed to satisfy constraint: "
        f"Member must not be null if the request has the following uri: {document_uri}",
    )
    assert answer == expected, f"a role-less ssm-document profile was answered with {answer!r}"

    pipeline_uri = f"codepipeline://{ctx.unique_name('sim2real-docrole-pl-')}"
    accepted_name = ctx.unique_name("sim2real-docrole-ok-")
    accepted_id = ac.create_configuration_profile(
        ApplicationId=app_id,
        Name=accepted_name,
        LocationUri=pipeline_uri,
        Type="AWS.Freeform",
        Tags=_OWNER_TAG,
    )["Id"]
    assert _APPCONFIG_ID.fullmatch(accepted_id), f"CreateConfigurationProfile answered Id {accepted_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=accepted_id,
                DeletionProtectionCheck="BYPASS",
            ),
            "ResourceNotFoundException",
        )
    )

    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    summary = {i["Name"]: i["LocationUri"] for p in pages for i in p["Items"]}
    assert summary == {accepted_name: pipeline_uri}, (
        f"profiles listed after the refusal: {summary!r}; expected only the codepipeline one"
    )

    # The identical ssm-document request, now naming a retrieval role, is accepted.
    twin_id = _create_when_role_usable(
        ac,
        ctx,
        ApplicationId=app_id,
        Name=rejected_name,
        LocationUri=document_uri,
        Type="AWS.Freeform",
        RetrievalRoleArn=role_arn,
        Tags=_OWNER_TAG,
    )["Id"]
    assert _APPCONFIG_ID.fullmatch(twin_id), f"CreateConfigurationProfile answered Id {twin_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=twin_id,
                DeletionProtectionCheck="BYPASS",
            ),
            "ResourceNotFoundException",
        )
    )
    stored = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=twin_id)
    read_back = (stored["LocationUri"], stored.get("RetrievalRoleArn") == role_arn)
    assert read_back == (document_uri, True), (
        f"the document profile with a role reads back LocationUri {read_back[0]!r}, same role={read_back[1]}"
    )
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    summary = {i["Name"]: i["LocationUri"] for p in pages for i in p["Items"]}
    assert summary == {accepted_name: pipeline_uri, rejected_name: document_uri}, (
        f"profiles listed with the role: {summary!r}; expected the codepipeline and document ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
