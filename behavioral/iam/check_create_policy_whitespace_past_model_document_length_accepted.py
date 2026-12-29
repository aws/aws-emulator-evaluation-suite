"""create-policy-whitespace-past-model-document-length-accepted."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-policy-whitespace-past-model-document-length-accepted'
GROUP = 'validation'
SERVICES = ['iam']

_MODEL_LENGTH = 131072
_STATEMENTS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "sqs:DeleteQueue", "Resource": "*"}],
}


def _padded(total: int) -> str:
    """The statement document with spaces after its opening brace, ``total`` characters long."""
    compact = json.dumps(_STATEMENTS, separators=(",", ":"))
    return "{" + " " * (total - len(compact)) + compact[1:]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _read_new(read, attempts: int = 6):
    """``read()``, retried while a just-created policy is not yet visible (NoSuchEntity)."""
    for attempt in range(attempts):
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePolicy stores whitespace-padded 131072- and 131073-character documents, since its size
    quota ignores whitespace; dense content over the quota is LimitExceeded, an empty document is
    ValidationError, and neither is created."""
    iam = ctx.client("iam")
    unchecked = ctx.client("iam", config=Config(parameter_validation=False))
    path = f"/{ctx.unique_name('sim2real-behav-pwl-')}/"
    arn = f"arn:aws:iam::{ctx.account}:policy{path}"
    tag = [{"Key": "sim2real", "Value": CHECK}]
    names = {k: ctx.unique_name(f"sim2real-behav-pwl-{k}-") for k in ("at", "past", "dense", "empty")}
    for name in names.values():
        ctx.on_cleanup(_teardown(lambda a=arn + name: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))

    for key, length in (("at", _MODEL_LENGTH), ("past", _MODEL_LENGTH + 1)):
        document = _padded(length)
        assert len(document) == length, f"construction: document is {len(document)} characters"
        created = iam.create_policy(
            PolicyName=names[key], Path=path, PolicyDocument=document, Tags=tag)["Policy"]
        assert created["Arn"] == arn + names[key], f"{length}-character policy ARN: {created['Arn']!r}"
        stored = _read_new(lambda k=key: iam.get_policy_version(
            PolicyArn=arn + names[k], VersionId="v1"))["PolicyVersion"]
        assert stored["Document"] == _STATEMENTS, (
            f"{length}-character document read back as {stored['Document']!r}")

    code, message = _refusal(lambda: iam.create_policy(
        PolicyName=names["dense"], Path=path, PolicyDocument="x" * (_MODEL_LENGTH + 1), Tags=tag))
    assert code == "LimitExceeded", f"131073 significant characters gave {code!r}: {message!r}"
    assert re.fullmatch(r"Cannot exceed quota for PolicySize: \d+", message), f"message: {message!r}"

    code, message = _refusal(lambda: unchecked.create_policy(
        PolicyName=names["empty"], Path=path, PolicyDocument="", Tags=tag))
    assert code == "ValidationError", f"an empty document gave {code!r}: {message!r}"
    expected = ("The specified value for policyDocument is invalid. "
                "It must contain only printable ASCII characters.")
    assert message == expected, f"message: expected {expected!r}, got {message!r}"

    for key in ("dense", "empty"):
        code, message = _refusal(lambda k=key: iam.get_policy(PolicyArn=arn + names[k]))
        assert code == "NoSuchEntity", f"reading the refused {key} policy gave {code!r}: {message!r}"
    want = sorted([names["at"], names["past"]])
    listed = _listed_until(ctx, iam, path, want)
    assert listed == want, f"policies under the run's path: {listed!r}"


def _listed_until(ctx, iam, path: str, want: list) -> list:
    """Policy names under ``path``, re-read until they equal ``want`` or the wait runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (30.0 if left is None else max(5.0, min(30.0, left - 60)))
    while True:
        listed = sorted(p["PolicyName"] for page in iam.get_paginator("list_policies").paginate(
            Scope="Local", PathPrefix=path) for p in page["Policies"])
        if listed == want or time.monotonic() > deadline:
            return listed
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
