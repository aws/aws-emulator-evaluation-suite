"""put-lexicon-with-tags-without-tag-resource-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-lexicon-with-tags-without-tag-resource-denied"
GROUP = "auth"
SERVICES = ["iam", "polly"]

_SESSION = "lexicon-writer"
_POLICY = "polly-lexicon-writer"
_TAGS = {"sim2real": CHECK, "team": "pronunciation"}
_LEXICON = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<lexicon version="1.0" xmlns="http://www.w3.org/2005/01/pronunciation-lexicon" '
    'alphabet="ipa" xml:lang="en-US">\n'
    "  <lexeme><grapheme>IEEE</grapheme><alias>I triple E</alias></lexeme>\n"
    "</lexicon>"
)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "resource:account-singleton:polly-lexicons")
def run(ctx) -> None:
    """A PutLexicon that carries Tags also needs polly:TagResource: without it the call is denied
    and stores no lexicon, while an untagged PutLexicon under the same policy succeeds; granting
    TagResource lets the identical tagged create through with its tags."""
    iam = ctx.client("iam")
    polly = ctx.client("polly")
    lexicon_scope = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/*"

    plain = "sim2real" + uuid.uuid4().hex[:12]
    tagged = "sim2real" + uuid.uuid4().hex[:12]
    plain_arn = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/{plain}"
    tagged_arn = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/{tagged}"
    # registered before the role's puts, so a put AWS accepts unexpectedly is still deleted
    for name in (plain, tagged):
        ctx.on_cleanup(_teardown(lambda n=name: polly.delete_lexicon(Name=n), "LexiconNotFoundException"))

    writer = {"Effect": "Allow", "Action": "polly:PutLexicon", "Resource": lexicon_scope}
    tagger = {"Effect": "Allow", "Action": "polly:TagResource", "Resource": lexicon_scope}
    writer_role = _make_role(ctx, iam, "sim2real-xsvc-polly-lexw-", [writer])
    tagger_role = _make_role(ctx, iam, "sim2real-xsvc-polly-lext-", [writer, tagger])
    writer_polly, caller = _assumed_polly(ctx, writer_role)
    tagger_polly, _ = _assumed_polly(ctx, tagger_role)

    # positive control: the writer's policy stores an untagged lexicon
    _until_allowed(lambda: writer_polly.put_lexicon(Name=plain, Content=_LEXICON))
    stored = _until_found(lambda: polly.get_lexicon(Name=plain))
    assert stored["LexiconAttributes"]["LexiconArn"] == plain_arn, (
        f"the untagged lexicon reads back with attributes {stored['LexiconAttributes']!r}"
    )

    denied = _refusal(lambda: writer_polly.put_lexicon(Name=tagged, Content=_LEXICON, Tags=_TAGS))
    expected = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: polly:TagResource on resource: {tagged_arn} "
        "because no identity-based policy allows the polly:TagResource action",
    )
    assert denied == expected, f"a tagged PutLexicon without polly:TagResource gave {denied!r}, expected {expected!r}"

    absent = _refusal(lambda: polly.get_lexicon(Name=tagged))
    assert absent == ("LexiconNotFoundException", "Lexicon not found"), (
        f"the refused tagged PutLexicon must store nothing; GetLexicon gave {absent!r}"
    )

    # twin: the identical tagged PutLexicon under a policy that also grants TagResource
    _until_allowed(lambda: tagger_polly.put_lexicon(Name=tagged, Content=_LEXICON, Tags=_TAGS))
    found = _until_tags(polly, tagged_arn, _TAGS)
    assert found == _TAGS, f"the tagged lexicon carries tags {found!r}, expected {_TAGS!r}"


def _until_tags(polly, arn, want):
    """The lexicon's tags, read until they equal ``want`` or ten reads have passed."""
    got = None
    for attempt in range(10):
        try:
            got = dict(polly.list_tags_for_resource(ResourceArn=arn)["Tags"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        if got == want:
            return got
        time.sleep(min(2 ** attempt, 8))
    return got


def _until_found(call):
    """``call()`` retried while a lexicon just stored is not yet readable."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LexiconNotFoundException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the lexicon never became readable")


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


def _until_allowed(call):
    """``call()`` retried while a role policy change is still propagating to Polly."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("the call never became allowed")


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
