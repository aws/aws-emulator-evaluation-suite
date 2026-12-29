"""synthesize-speech-scoped-to-one-lexicon-denied-without-it."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "synthesize-speech-scoped-to-one-lexicon-denied-without-it"
GROUP = "auth"
SERVICES = ["iam", "polly"]

_SESSION = "lexicon-speaker"
_POLICY = "polly-speak"
_TEXT = "The W3C publishes the pronunciation lexicon specification."
_LEXICON = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<lexicon version="1.0" xmlns="http://www.w3.org/2005/01/pronunciation-lexicon" '
    'alphabet="ipa" xml:lang="en-US">\n'
    "  <lexeme><grapheme>W3C</grapheme><alias>World Wide Web Consortium</alias></lexeme>\n"
    "</lexicon>"
)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "resource:account-singleton:polly-lexicons")
def run(ctx) -> None:
    """SynthesizeSpeech is authorized against each lexicon it names: a statement on one lexicon ARN
    admits a request naming only that lexicon and denies one naming no lexicon or another one,
    and under Resource "*" a Deny on one lexicon refuses every request that names it.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/api-permissions-reference.html
    """
    iam = ctx.client("iam")
    polly = ctx.client("polly")

    allowed = "sim2real" + uuid.uuid4().hex[:12]
    other = "sim2real" + uuid.uuid4().hex[:12]
    allowed_arn = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/{allowed}"
    other_arn = f"arn:aws:polly:{ctx.region}:{ctx.account}:lexicon/{other}"
    for name in (allowed, other):
        polly.put_lexicon(Name=name, Content=_LEXICON)
        ctx.on_cleanup(_teardown(lambda n=name: polly.delete_lexicon(Name=n), "LexiconNotFoundException"))

    # a statement on one lexicon ARN only
    scoped = {"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": allowed_arn}
    # synthesis on "*", with the other lexicon carved out
    wide = [
        {"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"},
        {"Effect": "Deny", "Action": "polly:SynthesizeSpeech", "Resource": other_arn},
    ]
    scoped_polly, scoped_caller = _assumed_polly(ctx, _make_role(ctx, iam, "sim2real-xsvc-polly-spk1-", [scoped]))
    wide_polly, wide_caller = _assumed_polly(ctx, _make_role(ctx, iam, "sim2real-xsvc-polly-spkw-", wide))

    def speak(client, lexicons):
        extra = {"LexiconNames": lexicons} if lexicons else {}
        return client.synthesize_speech(Text=_TEXT, VoiceId="Joanna", OutputFormat="pcm", SampleRate="8000",
                                        **extra)

    # positive controls: the wide role synthesizes with no lexicon and with the allowed one
    for lexicons in ([], [allowed]):
        out = _until_ready(lambda lx=lexicons: speak(wide_polly, lx))
        audio = out["AudioStream"].read()
        assert out["ContentType"] == "audio/pcm" and len(audio) > 0, (
            f"synthesis naming {lexicons!r} under Resource '*' gave {out['ContentType']!r} and {len(audio)} bytes"
        )

    # each named lexicon is authorized: the denied one refuses the request alone and beside the allowed one
    for lexicons in ([other], [allowed, other]):
        denied = _refusal(lambda lx=lexicons: speak(wide_polly, lx))
        expected = (
            "AccessDeniedException",
            f"User: {wide_caller} is not authorized to perform: polly:SynthesizeSpeech on resource: {other_arn} "
            "with an explicit deny in an identity-based policy",
        )
        assert denied == expected, f"synthesis naming {lexicons!r} gave {denied!r}, expected {expected!r}"

    # the lexicon-scoped statement admits a request naming its lexicon, and only that
    out = _until_ready(lambda: speak(scoped_polly, [allowed]))
    audio = out["AudioStream"].read()
    assert out["ContentType"] == "audio/pcm" and len(audio) > 0, (
        f"synthesis naming the allowed lexicon under its scoped statement gave {out['ContentType']!r} "
        f"and {len(audio)} bytes"
    )
    for lexicons, on in (([], ""), ([other], f" on resource: {other_arn}"), ([allowed, other], f" on resource: {other_arn}")):
        denied = _refusal(lambda lx=lexicons: speak(scoped_polly, lx))
        expected = (
            "AccessDeniedException",
            f"User: {scoped_caller} is not authorized to perform: polly:SynthesizeSpeech{on} "
            "because no identity-based policy allows the polly:SynthesizeSpeech action",
        )
        assert denied == expected, (
            f"synthesis naming {lexicons!r} under a lexicon-scoped statement gave {denied!r}, expected {expected!r}"
        )


def _until_ready(call):
    """``call()`` retried while a policy change or a new lexicon is still propagating to synthesis."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "LexiconNotFoundException") or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("the synthesis never became allowed")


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
