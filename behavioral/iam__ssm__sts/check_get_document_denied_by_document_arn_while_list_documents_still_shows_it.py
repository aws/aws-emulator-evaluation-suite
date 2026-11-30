"""get-document-denied-by-document-arn-while-list-documents-still-shows-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-document-denied-by-document-arn-while-list-documents-still-shows-it"
GROUP = "document-authorization"
SERVICES = ["iam", "ssm", "sts"]

_PROPAGATION_S = 120.0
# A policy change, or a session token just issued, reaches every SSM host only eventually.
_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")

_CONTENT = {
    "schemaVersion": "2.2",
    "description": "Prints a fixed line.",
    "mainSteps": [
        {
            "action": "aws:runShellScript",
            "name": "echoLine",
            "inputs": {"runCommand": ["echo document-authorization"]},
        }
    ],
}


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


def _delete_role(iam, name: str) -> None:
    """Inline policies go first, else DeleteRole answers DeleteConflict."""
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _denial(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises once its token is accepted; success raises."""
    delay = 1.0
    for _ in range(10):
        try:
            result = fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "UnrecognizedClientException":
                time.sleep(delay)
                delay = min(delay * 2, 16.0)
                continue
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")
    raise AssertionError("the role's session token was never accepted")


def _until_allowed(fn, what: str):
    """``fn()`` once IAM has propagated: only AccessDeniedException is waited through."""
    deadline = time.monotonic() + _PROPAGATION_S
    delay = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING:
                raise
            if time.monotonic() > deadline:
                break
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what}: still AccessDeniedException after {_PROPAGATION_S}s")


def _assume(sts, role_arn: str, session: str) -> dict:
    """Credentials of ``role_arn``, waiting for a new role's trust policy to take effect."""
    delay = 1.0
    last = None
    for _ in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc.response["Error"]["Code"]
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError(f"the new role could not be assumed: last answer {last!r}")


def _listed(ssm, run_value: str) -> set[str]:
    """Names ListDocuments returns for documents tagged with this run's value."""
    names: set[str] = set()
    pages = ssm.get_paginator("list_documents").paginate(
        Filters=[{"Key": "tag:sim2real-run", "Values": [run_value]}]
    )
    for page in pages:
        names.update(d["Name"] for d in page["DocumentIdentifiers"])
    return names


def _policy(partition: str, account: str, region: str, denied_doc: str | None) -> str:
    statements = [
        {"Effect": "Allow", "Action": ["ssm:ListDocuments", "ssm:GetDocument"], "Resource": "*"}
    ]
    if denied_doc is not None:
        statements.append(
            {
                "Effect": "Deny",
                "Action": "ssm:GetDocument",
                "Resource": f"arn:{partition}:ssm:{region}:{account}:document/{denied_doc}",
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDocuments is authorized for the whole account, so an explicit Deny on one document's ARN
    leaves that document listed while GetDocument on it is refused; dropping the Deny restores it.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_ssm.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")

    run_value = ctx.unique_name("docauth-")
    open_doc = ctx.unique_name("sim2real-xsvc-open-")
    denied_doc = ctx.unique_name("sim2real-xsvc-denied-")
    content = json.dumps(_CONTENT)
    doc_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-run", "Value": run_value}]
    for name in (open_doc, denied_doc):
        ssm.create_document(
            Name=name, Content=content, DocumentType="Command", DocumentFormat="JSON", Tags=doc_tags
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument")
        )

    role = ctx.unique_name("sim2real-xsvc-docreader-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-documents",
        PolicyDocument=_policy(partition, ctx.account, ctx.region, denied_doc),
    )

    session = ctx.unique_name("docauth-")
    reader = ctx.client("ssm", creds=_assume(sts, role_arn, session))

    opened = _until_allowed(lambda: reader.get_document(Name=open_doc), "GetDocument on the open one")
    assert json.loads(opened["Content"]) == _CONTENT, (
        f"the role read back other content for the open document: {opened['Content']!r}"
    )

    deadline = time.monotonic() + _PROPAGATION_S
    listed = _until_allowed(lambda: _listed(reader, run_value), "ListDocuments as the role")
    while listed != {open_doc, denied_doc} and time.monotonic() < deadline:
        time.sleep(2.0)
        listed = _until_allowed(lambda: _listed(reader, run_value), "ListDocuments as the role")
    assert listed == {open_doc, denied_doc}, (
        f"ListDocuments as the role should show both documents, the denied one too; "
        f"it showed {len(listed)} of them (open listed: {open_doc in listed}, "
        f"denied listed: {denied_doc in listed})"
    )

    code, message = _denial(lambda: reader.get_document(Name=denied_doc))
    assert code == "AccessDeniedException", (
        f"GetDocument on the denied document: expected AccessDeniedException, got {code!r}"
    )
    # The caller's session ARN and the document ARN are the request's own values in between.
    assert message.startswith("User: arn:") and message.endswith(
        " with an explicit deny in an identity-based policy"
    ), f"GetDocument refusal ran {message!r}"
    assert " is not authorized to perform: ssm:GetDocument on resource: arn:" in message, (
        f"GetDocument refusal should name ssm:GetDocument on a document ARN, got {message!r}"
    )

    intact = ssm.get_document(Name=denied_doc)
    assert json.loads(intact["Content"]) == _CONTENT, (
        f"the denied document should be intact for its owner, read {intact['Content']!r}"
    )

    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-documents",
        PolicyDocument=_policy(partition, ctx.account, ctx.region, None),
    )
    restored = _until_allowed(
        lambda: reader.get_document(Name=denied_doc), "GetDocument after the Deny was dropped"
    )
    assert json.loads(restored["Content"]) == _CONTENT, (
        f"with the Deny dropped the role should read the document, got {restored['Content']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
