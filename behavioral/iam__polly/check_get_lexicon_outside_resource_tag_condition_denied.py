"""get-lexicon-outside-resource-tag-condition-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-lexicon-outside-resource-tag-condition-denied"
GROUP = "auth"
SERVICES = ["iam", "polly"]

_SESSION = "lexicon-reader"
_POLICY = "polly-tagged-reader"
_LEXICON = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<lexicon version="1.0" xmlns="http://www.w3.org/2005/01/pronunciation-lexicon" '
    'alphabet="ipa" xml:lang="en-US">\n'
    "  <lexeme><grapheme>NATO</grapheme><alias>North Atlantic Treaty Organization</alias></lexeme>\n"
    "</lexicon>"
)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "resource:account-singleton:polly-lexicons")
def run(ctx) -> None:
    """GetLexicon under an aws:ResourceTag condition is decided by each lexicon's own tags: the
    lexicon tagged with the required value is readable, and one tagged with another value is denied.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_polly.html
    """
    iam = ctx.client("iam")
    polly = ctx.client("polly")

    match = "sim2real" + uuid.uuid4().hex[:12]
    miss = "sim2real" + uuid.uuid4().hex[:12]
    miss_arn = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/{miss}"
    for name, team in ((match, "speech"), (miss, "music")):
        polly.put_lexicon(Name=name, Content=_LEXICON, Tags={"sim2real": CHECK, "team": team})
        ctx.on_cleanup(_teardown(lambda n=name: polly.delete_lexicon(Name=n), "LexiconNotFoundException"))

    reader = {
        "Effect": "Allow", "Action": "polly:GetLexicon",
        "Resource": f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/*",
        "Condition": {"StringEquals": {"aws:ResourceTag/team": "speech"}},
    }
    as_role, caller = _assumed_polly(ctx, _make_role(ctx, iam, "sim2real-xsvc-polly-abac-", [reader]))

    def denial(arn):
        return (
            "AccessDeniedException",
            f"User: {caller} is not authorized to perform: polly:GetLexicon on resource: {arn} "
            "because no identity-based policy allows the polly:GetLexicon action",
        )

    # positive control: the lexicon carrying team=speech is readable
    got = _until(lambda: as_role.get_lexicon(Name=match), "AccessDeniedException",
                 "GetLexicon on the team=speech lexicon")
    assert got["Lexicon"]["Name"] == match, f"GetLexicon on the matching lexicon returned {got['Lexicon']!r}"

    denied = _refusal(lambda: as_role.get_lexicon(Name=miss))
    assert denied == denial(miss_arn), f"GetLexicon on a team=music lexicon gave {denied!r}, expected {denial(miss_arn)!r}"
    owner_read = polly.get_lexicon(Name=miss)["Lexicon"]["Name"]
    assert owner_read == miss, f"the denied lexicon must still exist for its owner; GetLexicon named {owner_read!r}"


def _until(call, code, what):
    """``call()`` retried while it answers ``code``: a policy or tag change is still propagating."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError(f"{what} still answered {code} after ten attempts")


def _make_role(ctx, iam, prefix, statements):
    """A role this account may assume, holding ``statements`` as its one inline policy."""
    role = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY,
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return role, arn


def _assumed_polly(ctx, role):
    """A Polly client on a fresh session of ``role`` and the session's caller ARN."""
    name, arn = role
    creds = _session_creds(ctx, arn)
    caller = _caller_arn(ctx.client("sts", creds=creds))
    assert caller == f"arn:aws:sts::{ctx.account}:assumed-role/{name}/{_SESSION}", (
        f"the assumed session resolved to {caller!r}"
    )
    return ctx.client("polly", creds=creds), caller


def _caller_arn(sts):
    """The session's ARN; a brand-new session token is retried while STS still calls it invalid."""
    for attempt in range(10):
        try:
            return sts.get_caller_identity()["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the new session's token was never accepted")


def _remove_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _session_creds(ctx, role_arn):
    """Keys of a session on ``role_arn``; AssumeRole is retried while the new trust policy propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("AssumeRole on the new role never succeeded")


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success fails with what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
