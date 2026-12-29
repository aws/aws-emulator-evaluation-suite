"""listings-allowed-only-on-lexicon-arns-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listings-allowed-only-on-lexicon-arns-denied"
GROUP = "auth"
SERVICES = ["iam", "polly"]

_SESSION = "voice-lister"
_POLICY = "polly-listings"
_LISTINGS = ["polly:DescribeVoices", "polly:ListLexicons", "polly:ListSpeechSynthesisTasks"]
_LEXICON = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<lexicon version="1.0" xmlns="http://www.w3.org/2005/01/pronunciation-lexicon" '
    'alphabet="ipa" xml:lang="en-US">\n'
    "  <lexeme><grapheme>W3C</grapheme><alias>World Wide Web Consortium</alias></lexeme>\n"
    "</lexicon>"
)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "resource:account-singleton:polly-lexicons")
def run(ctx) -> None:
    """DescribeVoices, ListLexicons and ListSpeechSynthesisTasks name no resource ARN, so a statement
    scoped to lexicon ARNs refuses them with AccessDeniedException while it admits GetLexicon once
    the policy has propagated; the same actions on Resource "*" are admitted.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/api-permissions-reference.html
    """
    iam = ctx.client("iam")
    polly = ctx.client("polly")
    lexicon_scope = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/*"

    lexicon = "sim2real" + uuid.uuid4().hex[:12]
    polly.put_lexicon(Name=lexicon, Content=_LEXICON)
    ctx.on_cleanup(_teardown(lambda n=lexicon: polly.delete_lexicon(Name=n), "LexiconNotFoundException"))

    scoped = {"Effect": "Allow", "Action": ["polly:GetLexicon", *_LISTINGS], "Resource": lexicon_scope}
    wide = {"Effect": "Allow", "Action": _LISTINGS, "Resource": "*"}
    scoped_role = _make_role(ctx, iam, "sim2real-xsvc-polly-list-", [scoped])
    wide_role = _make_role(ctx, iam, "sim2real-xsvc-polly-listw-", [scoped, wide])

    scoped_polly, caller = _assumed_polly(ctx, scoped_role)
    wide_polly, _ = _assumed_polly(ctx, wide_role)

    # positive control: the scoped statement is in force once GetLexicon on the lexicon ARN is admitted
    got = _until_allowed(lambda: scoped_polly.get_lexicon(Name=lexicon))
    assert got["Lexicon"]["Name"] == lexicon, (
        f"GetLexicon under the scoped role, once the policy propagated, returned {got['Lexicon']!r}"
    )

    # twin control: the same actions on Resource "*" are admitted
    voices = _until_allowed(lambda: wide_polly.describe_voices(LanguageCode="en-US"))["Voices"]
    off_filter = [v["Id"] for v in voices
                  if "en-US" not in [v["LanguageCode"], *v.get("AdditionalLanguageCodes", [])]]
    assert voices and not off_filter, (
        f"DescribeVoices under Resource '*' returned {len(voices)} voices; not speaking en-US: {off_filter!r}"
    )
    names = _lexicon_names(lambda **kw: _until_allowed(lambda: wide_polly.list_lexicons(**kw)))
    assert lexicon in names, f"ListLexicons under Resource '*' omitted the lexicon; {len(names)} listed"
    tasks = _until_allowed(lambda: wide_polly.list_speech_synthesis_tasks(MaxResults=1))
    # admission only: the listing's content is not graded here
    assert isinstance(tasks.get("SynthesisTasks"), list) and len(tasks["SynthesisTasks"]) <= 1, (
        f"ListSpeechSynthesisTasks under Resource '*' was not admitted with a task list of at most "
        f"MaxResults=1 entries; returned keys {sorted(tasks)!r}"
    )

    calls = {
        "polly:DescribeVoices": lambda: scoped_polly.describe_voices(LanguageCode="en-US"),
        "polly:ListLexicons": lambda: scoped_polly.list_lexicons(),
        "polly:ListSpeechSynthesisTasks": lambda: scoped_polly.list_speech_synthesis_tasks(MaxResults=1),
    }
    for action in _LISTINGS:
        denied = _refusal(calls[action])
        expected = (
            "AccessDeniedException",
            f"User: {caller} is not authorized to perform: {action} "
            f"because no identity-based policy allows the {action} action",
        )
        assert denied == expected, f"{action} under a lexicon-scoped statement gave {denied!r}, expected {expected!r}"


def _lexicon_names(list_page):
    """Every lexicon name across ListLexicons pages."""
    names, token = set(), None
    while True:
        page = list_page(**({"NextToken": token} if token else {}))
        names |= {x["Name"] for x in page["Lexicons"]}
        token = page.get("NextToken")
        if not token:
            return names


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
