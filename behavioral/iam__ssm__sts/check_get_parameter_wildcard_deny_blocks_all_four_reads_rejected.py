"""get-parameter-wildcard-deny-blocks-all-four-reads-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameter-wildcard-deny-blocks-all-four-reads-rejected"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _until_ok(fn, code: str):
    """``fn()``, retrying ``code`` with backoff while a role or policy change propagates."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            settling = {code, "UnrecognizedClientException"}
            if exc.response["Error"]["Code"] not in settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _until_refused(fn):
    """The (code, message) ``fn`` raises once a newly added Deny is in force, bounded."""
    for attempt in range(10):
        try:
            fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            # A new session's token can briefly be unrecognized by SSM; that is no answer yet.
            if code != "UnrecognizedClientException" or attempt == 9:
                return code, exc.response["Error"]["Message"]
        if attempt == 9:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the call kept succeeding after the Deny statement was added")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Deny of ssm:GetParameter* under an Allow of ssm:* refuses all four value reads with the
    explicit-deny message, leaves tag reads working, and removing it restores the reads.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-retrieval-authorization.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    folder = "/" + ctx.unique_name("sim2real-xsvc-gpdeny")
    leaf = f"{folder}/secret"
    ssm.put_parameter(Name=leaf, Value="kept-back", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=leaf), "ParameterNotFound"))

    prefix = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter"
    granted = [f"{prefix}{folder}", f"{prefix}{leaf}"]
    role = ctx.unique_name("sim2real-xsvc-gpdeny-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="broad", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:*", "Resource": granted}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="broad"), "NoSuchEntity"))

    session = ctx.unique_name("sim2real-xsvc-s-")
    c = _until_ok(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session),
                  "AccessDenied")["Credentials"]
    user = ctx.client("ssm", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })

    # Positive control before the Deny: the broad Allow serves the value.
    before = _until_ok(lambda: user.get_parameter(Name=leaf), "AccessDeniedException")
    assert before["Parameter"]["Value"] == "kept-back", f"GetParameter returned {before!r}"

    iam.put_role_policy(RoleName=role, PolicyName="no-values", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "ssm:GetParameter*", "Resource": granted}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="no-values"), "NoSuchEntity"))

    who = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"

    def denied(action: str, resource: str) -> tuple[str, str]:
        return ("AccessDeniedException",
                f"User: {who} is not authorized to perform: ssm:{action} on resource: "
                f"{resource} with an explicit deny in an identity-based policy")

    got = _until_refused(lambda: user.get_parameter(Name=leaf))
    assert got == denied("GetParameter", f"{prefix}{leaf}"), f"GetParameter answered {got!r}"
    got = _until_refused(lambda: user.get_parameters(Names=[leaf]))
    assert got == denied("GetParameters", f"{prefix}{leaf}"), f"GetParameters answered {got!r}"
    got = _until_refused(lambda: user.get_parameter_history(Name=leaf))
    assert got == denied("GetParameterHistory", f"{prefix}{leaf}"), (
        f"GetParameterHistory answered {got!r}")
    got = _until_refused(lambda: user.get_parameters_by_path(Path=folder))
    assert got == denied("GetParametersByPath", f"{prefix}{folder}"), (
        f"GetParametersByPath answered {got!r}")

    # ListTagsForResource does not match GetParameter*, so the Allow still serves it.
    tags_seen = _until_ok(
        lambda: user.list_tags_for_resource(ResourceType="Parameter", ResourceId=leaf),
        "AccessDeniedException")["TagList"]
    assert {"Key": "sim2real", "Value": CHECK} in tags_seen, (
        f"ListTagsForResource under the Deny returned {tags_seen!r}")

    # With the Deny gone, the Allow serves every one of the four reads again.
    iam.delete_role_policy(RoleName=role, PolicyName="no-values")
    one = _until_ok(lambda: user.get_parameter(Name=leaf), "AccessDeniedException")
    assert one["Parameter"]["Value"] == "kept-back", (
        f"GetParameter after the Deny was removed returned {one['Parameter']!r}")
    many = _until_ok(lambda: user.get_parameters(Names=[leaf]), "AccessDeniedException")
    assert [p["Value"] for p in many["Parameters"]] == ["kept-back"], (
        f"GetParameters after the Deny was removed returned {many['Parameters']!r}")
    assert many["InvalidParameters"] == [], (
        f"GetParameters after the Deny was removed flagged {many['InvalidParameters']!r}")
    history = _until_ok(lambda: user.get_parameter_history(Name=leaf), "AccessDeniedException")
    assert [h["Value"] for h in history["Parameters"]] == ["kept-back"], (
        f"GetParameterHistory after the Deny was removed returned {history['Parameters']!r}")
    path = _until_ok(lambda: user.get_parameters_by_path(Path=folder), "AccessDeniedException")
    assert [(p["Name"], p["Value"]) for p in path["Parameters"]] == [(leaf, "kept-back")], (
        f"GetParametersByPath after the Deny was removed returned {path['Parameters']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
