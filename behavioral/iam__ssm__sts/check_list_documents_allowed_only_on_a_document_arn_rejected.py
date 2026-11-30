"""list-documents-allowed-only-on-a-document-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-documents-allowed-only-on-a-document-arn-rejected"
GROUP = "document-authorization"
SERVICES = ["iam", "ssm", "sts"]

_WAIT_S = 120.0
# A new policy, or a just-issued session token, is not accepted everywhere at once.
_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")

_AUTOMATION = {
    "schemaVersion": "0.3",
    "description": "Sleeps for one second.",
    "mainSteps": [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}


def _teardown(undo, *not_found: str):
    """Cleanup that raises on any error but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, past any token propagation; raises on success."""
    pause = 1.0
    for _ in range(10):
        try:
            out = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "UnrecognizedClientException":
                return code, exc.response["Error"].get("Message", "")
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
            continue
        raise AssertionError(f"the call was expected to be refused and succeeded: {out!r}")
    raise AssertionError("the session token was never accepted")


def _retry_denied(fn, label: str):
    """Call ``fn`` with backoff while IAM still answers AccessDeniedException."""
    stop = time.monotonic() + _WAIT_S
    pause = 1.0
    last = ""
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _PROPAGATING or time.monotonic() > stop:
                raise
            last = exc.response["Error"].get("Message", "")
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError(f"{label}: still AccessDeniedException after {_WAIT_S}s: {last!r}")


def _session_creds(sts, role_arn: str, session: str) -> dict:
    """Temporary credentials for ``role_arn``, retried while its trust policy propagates."""
    pause = 1.0
    for _ in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
            continue
        return {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }
    raise AssertionError("AssumeRole on the new role kept answering AccessDenied")


def _names_for(ssm, marker: str) -> set[str]:
    found: set[str] = set()
    for page in ssm.get_paginator("list_documents").paginate(
        Filters=[{"Key": "tag:sim2real-marker", "Values": [marker]}]
    ):
        found.update(d["Name"] for d in page["DocumentIdentifiers"])
    return found


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ssm:ListDocuments has no resource type, so an Allow scoped to a document ARN never grants it
    while GetDocument on that ARN works; a twin role whose Allow names "*" lists the document.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_ssm.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")

    marker = ctx.unique_name("scoped-")
    doc = ctx.unique_name("sim2real-xsvc-scoped-")
    ssm.create_document(
        Name=doc,
        Content=json.dumps(_AUTOMATION),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-marker", "Value": marker}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    partition = None
    roles: dict[str, str] = {}
    for label in ("scoped", "wide"):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        arn = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                }
            ),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
        roles[label] = name
        partition = arn.split(":")[1]
    doc_arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:document/{doc}"

    # The twins differ only in the Resource their ssm:ListDocuments statement names.
    for label, list_resource in (("scoped", doc_arn), ("wide", "*")):
        iam.put_role_policy(
            RoleName=roles[label],
            PolicyName="document-access",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "ssm:GetDocument", "Resource": doc_arn},
                        {"Effect": "Allow", "Action": "ssm:ListDocuments", "Resource": list_resource},
                    ],
                }
            ),
        )

    sessions = {label: ctx.unique_name(f"{label}-") for label in roles}
    callers = {
        label: ctx.client(
            "ssm",
            creds=_session_creds(
                sts, f"arn:{partition}:iam::{ctx.account}:role/{roles[label]}", sessions[label]
            ),
        )
        for label in roles
    }

    for label, caller in callers.items():
        read = _retry_denied(lambda c=caller: c.get_document(Name=doc), f"{label} GetDocument")
        assert read["Name"] == doc and json.loads(read["Content"]) == _AUTOMATION, (
            f"GetDocument as the {label} role returned {read['Name']!r} with "
            f"content {read['Content']!r}"
        )

    stop = time.monotonic() + _WAIT_S
    names = _retry_denied(lambda: _names_for(callers["wide"], marker), "wide ListDocuments")
    while doc not in names and time.monotonic() < stop:
        time.sleep(2.0)
        names = _retry_denied(lambda: _names_for(callers["wide"], marker), "wide ListDocuments")
    assert names == {doc}, (
        f"with ssm:ListDocuments on '*' the list filtered to this document's tag should hold "
        f"exactly it; it held {len(names)} name(s), ours included: {doc in names}"
    )

    code, message = _refusal(lambda: callers["scoped"].list_documents())
    assert code == "AccessDeniedException", (
        f"ListDocuments under a document-scoped Allow: expected AccessDeniedException, got {code!r}"
    )
    # The session ARN and the account-wide resource are the request's own values in between.
    assert message.startswith("User: arn:") and message.endswith(
        ":* because no identity-based policy allows the ssm:ListDocuments action"
    ), f"ListDocuments refusal ran {message!r}"
    assert " is not authorized to perform: ssm:ListDocuments on resource: arn:" in message, (
        f"ListDocuments refusal should name ssm:ListDocuments on a resource ARN, got {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
