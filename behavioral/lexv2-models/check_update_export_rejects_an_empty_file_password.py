"""update-export-rejects-an-empty-file-password."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import re
import struct
import time
import zipfile
import zlib

import requests
from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from behavioral_harness import tags

CHECK = "update-export-rejects-an-empty-file-password"
GROUP = "export"
SERVICES = ["lexv2-models"]

_LOCALE = "en_GB"
_LEX_ID = re.compile(r"[0-9A-Z]{10}")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BUSY = ("Creating", "Updating", "Versioning", "Importing", "Deleting")


def _limit(ctx, ceiling: float) -> float:
    """A wait no longer than the runner's remaining time, when it reports one."""
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 40.0))


def _await(read, ok, label: str, budget_s: float):
    """Poll ``read`` until ``ok`` holds; raise with the last value once the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not seen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _cleanup(step, *absent: str):
    """A teardown for ``step`` that tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return go


def _delete_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot when it is idle and wait for DescribeBot to stop finding it."""
    deadline = time.monotonic() + _limit(ctx, 60.0)
    issued = False
    while time.monotonic() < deadline:
        try:
            state = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not issued and state not in _BUSY:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
            issued = True
        time.sleep(2)
    raise AssertionError(f"the bot outlived its delete (delete issued: {issued})")


def _refused(call):
    """(code, message, HTTP status) of the error ``call`` raises; an acceptance raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"UpdateExport accepted an empty filePassword: {answer!r}")


def _completed(ctx, lex, export_id: str, label: str) -> dict:
    """DescribeExport after the export leaves InProgress, asserted Completed."""
    seen = _await(lambda: lex.describe_export(exportId=export_id),
                  lambda d: d["exportStatus"] != "InProgress", label, _limit(ctx, 180.0))
    assert seen["exportStatus"] == "Completed", (
        f"{label} ended {seen['exportStatus']!r}: {seen.get('failureReasons')!r}"
    )
    return seen


def _archive(ctx, url: str) -> tuple[bytes, list]:
    """The archive at the published download URL and its file entries."""
    got = requests.get(ctx.endpoint_url(url), verify=ctx.http_verify, timeout=60)
    assert got.status_code == 200, f"the archive download answered HTTP {got.status_code}"
    files = [i for i in zipfile.ZipFile(io.BytesIO(got.content)).infolist() if not i.is_dir()]
    return got.content, files


def _decrypt(blob: bytes, info: zipfile.ZipInfo, secret: str):
    """The plaintext of one encrypted entry under ``secret``; None when its checks refuse it."""
    if info.compress_type != 99:
        try:
            return zipfile.ZipFile(io.BytesIO(blob)).read(info.filename, pwd=secret.encode())
        except (RuntimeError, zipfile.BadZipFile, zlib.error):
            return None
    at, aes = 0, None
    while at + 4 <= len(info.extra):
        tag_id, length = struct.unpack_from("<HH", info.extra, at)
        if tag_id == 0x9901:
            aes = info.extra[at + 4:at + 4 + length]
        at += 4 + length
    assert aes is not None and len(aes) == 7, f"AES entry extra field {info.extra!r}"
    strength, inner = aes[4], struct.unpack_from("<H", aes, 5)[0]
    assert strength in (1, 2, 3) and inner in (0, 8), f"AES strength {strength}, method {inner}"
    size, salt_size = 8 + 8 * strength, 4 + 4 * strength
    head_name, head_extra = struct.unpack_from("<HH", blob, info.header_offset + 26)
    offset = info.header_offset + 30 + head_name + head_extra
    payload = blob[offset:offset + info.compress_size]
    salt, verifier = payload[:salt_size], payload[salt_size:salt_size + 2]
    sealed, mac = payload[salt_size + 2:-10], payload[-10:]
    derived = hashlib.pbkdf2_hmac("sha1", secret.encode(), salt, 1000, 2 * size + 2)
    if derived[2 * size:] != verifier:
        return None
    if hmac.new(derived[size:2 * size], sealed, hashlib.sha1).digest()[:10] != mac:
        return None
    ecb = Cipher(algorithms.AES(derived[:size]), modes.ECB()).encryptor()
    pad = b"".join(ecb.update(i.to_bytes(16, "little")) for i in range(1, len(sealed) // 16 + 2))
    raw = bytes(x ^ y for x, y in zip(sealed, pad))
    return raw if inner == 0 else zlib.decompress(raw, -15)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateExport refuses an empty filePassword with ValidationException and leaves the archive
    unprotected, while a one-character password, the shortest legal value, encrypts it: the manifest
    decrypts under that password to the plain export's and is refused under another.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_UpdateExport.html
    """
    lex = ctx.client("lexv2-models")
    unchecked = ctx.client("lexv2-models", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-lexpwe-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real export password bound", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexpwebot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=360,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _delete_bot(ctx, lex, bot_id))
    assert _LEX_ID.fullmatch(bot_id), f"CreateBot gave a botId of length {len(bot_id)}"
    state = _await(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                   lambda s: s != "Creating", "the bot leaving Creating", _limit(ctx, 120.0))
    assert state == "Available", f"the new bot settled at {state!r}"
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.5)
    _await(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                           localeId=_LOCALE)["botLocaleStatus"],
           lambda s: s != "Creating", "the locale leaving Creating", _limit(ctx, 120.0))

    spec = {"botLocaleExportSpecification": {
        "botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}}
    export_id = lex.create_export(resourceSpecification=spec, fileFormat="LexJson")["exportId"]
    ctx.on_cleanup(_cleanup(lambda: lex.delete_export(exportId=export_id),
                            "ResourceNotFoundException"))
    assert _LEX_ID.fullmatch(export_id), f"CreateExport gave an exportId of length {len(export_id)}"
    before = _completed(ctx, lex, export_id, "the export")
    plain, files = _archive(ctx, before["downloadUrl"])
    locked = [i.filename for i in files if i.flag_bits & 0x1]
    assert files and not locked, f"before any update {locked!r} of {len(files)} files were encrypted"
    manifest = next((i for i in files if i.filename.lower().endswith("manifest.json")), None)
    assert manifest, f"the plain archive holds no manifest; entries {[i.filename for i in files]!r}"
    expected = json.loads(zipfile.ZipFile(io.BytesIO(plain)).read(manifest.filename))

    code, message, status = _refused(
        lambda: unchecked.update_export(exportId=export_id, filePassword=""))
    assert (code, message) == ("ValidationException", "1 validation error detected: Value at "
                               "'filePassword' failed to satisfy constraint: Member must have "
                               "length greater than or equal to 1"), (
        f"an empty filePassword was refused with {(code, message)!r}"
    )
    assert status == 400, f"the refusal carried HTTP {status!r}"

    after = _completed(ctx, lex, export_id, "the export after the refusal")
    assert after["lastUpdatedDateTime"] == before["lastUpdatedDateTime"], (
        f"the refused update moved lastUpdatedDateTime from {before['lastUpdatedDateTime']!r} "
        f"to {after['lastUpdatedDateTime']!r}"
    )
    _, files = _archive(ctx, after["downloadUrl"])
    locked = [i.filename for i in files if i.flag_bits & 0x1]
    assert files and not locked, f"after the refusal {locked!r} of {len(files)} files were encrypted"

    lex.update_export(exportId=export_id, filePassword="k")
    protected = _completed(ctx, lex, export_id, "the export after a one-character password")
    sealed, files = _archive(ctx, protected["downloadUrl"])
    unlocked = [i.filename for i in files if not i.flag_bits & 0x1]
    assert files and not unlocked, f"a one-character password left {unlocked!r} unencrypted"
    entry = next((i for i in files if i.filename.endswith("/" + manifest.filename)), None)
    assert entry, f"the protected archive holds no manifest; entries {[i.filename for i in files]!r}"
    assert _decrypt(sealed, entry, ctx.unique_name("Other-")) is None, (
        "the protected manifest passed its integrity check under a different password"
    )
    opened = _decrypt(sealed, entry, "k")
    assert opened is not None, "the protected manifest was refused under the one-character password"
    assert json.loads(opened) == expected, (
        f"the manifest decrypted under the one-character password {json.loads(opened)!r} "
        f"differs from the plain export's {expected!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
