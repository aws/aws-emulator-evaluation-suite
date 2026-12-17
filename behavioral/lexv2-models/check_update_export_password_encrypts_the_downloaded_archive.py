"""update-export-password-encrypts-the-downloaded-archive."""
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
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from behavioral_harness import tags

CHECK = "update-export-password-encrypts-the-downloaded-archive"
GROUP = "export"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_LEX_ID = re.compile(r"[0-9A-Z]{10}")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_TRANSIENT = ("Creating", "Updating", "Versioning", "Importing", "Deleting")


def _wait_s(ctx, ceiling: float) -> float:
    """A poll bound no longer than what the runner has left."""
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 40.0))


def _until(read, ok, label: str, budget_s: float):
    """Read until ``ok(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _undo(action, *missing: str):
    """Run ``action`` at teardown; only the resource's not-found codes count as already gone."""
    def runner() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return runner


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot once it is idle, then wait until DescribeBot stops finding it."""
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    asked = False
    while time.monotonic() < deadline:
        try:
            state = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and state not in _TRANSIENT:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
            asked = True
        time.sleep(2)
    raise AssertionError(f"the bot was still described after its delete (delete sent: {asked})")


def _fetch(ctx, url: str) -> bytes:
    """Download the export archive from the URL DescribeExport published."""
    got = requests.get(ctx.endpoint_url(url), verify=ctx.http_verify, timeout=60)
    assert got.status_code == 200, f"the archive download answered HTTP {got.status_code}"
    return got.content


def _aes_header(extra: bytes) -> tuple[int, int]:
    """(key strength, real compression method) from an entry's WinZip AES extra field."""
    at = 0
    while at + 4 <= len(extra):
        field, size = struct.unpack_from("<HH", extra, at)
        if field == 0x9901:
            return extra[at + 8], struct.unpack_from("<H", extra, at + 9)[0]
        at += 4 + size
    raise AssertionError(f"an AES-marked entry carries no 0x9901 extra field: {extra!r}")


def _opens(blob: bytes, info: zipfile.ZipInfo, pwd: bytes):
    """The entry's plaintext under ``pwd``, or None when its integrity check refuses ``pwd``."""
    if info.compress_type != 99:
        try:
            return zipfile.ZipFile(io.BytesIO(blob)).read(info.filename, pwd=pwd)
        except (RuntimeError, zipfile.BadZipFile, zlib.error):
            return None
    strength, method = _aes_header(info.extra)
    assert strength in (1, 2, 3), f"AES key strength byte {strength!r}"
    key_len, salt_len = 8 + 8 * strength, 4 + 4 * strength
    name_len, extra_len = struct.unpack_from("<HH", blob, info.header_offset + 26)
    start = info.header_offset + 30 + name_len + extra_len
    data = blob[start:start + info.compress_size]
    salt, check, body, tag = (data[:salt_len], data[salt_len:salt_len + 2],
                              data[salt_len + 2:-10], data[-10:])
    keys = hashlib.pbkdf2_hmac("sha1", pwd, salt, 1000, 2 * key_len + 2)
    if keys[-2:] != check:
        return None
    if hmac.new(keys[key_len:2 * key_len], body, hashlib.sha1).digest()[:10] != tag:
        return None
    block = Cipher(algorithms.AES(keys[:key_len]), modes.ECB()).encryptor()
    stream = b"".join(block.update(n.to_bytes(16, "little"))
                      for n in range(1, len(body) // 16 + 2))
    packed = bytes(a ^ b for a, b in zip(body, stream))
    assert method in (0, 8), f"AES entry wraps compression method {method!r}"
    return packed if method == 0 else zlib.decompress(packed, -15)


def _finished(ctx, lex, export_id: str, label: str) -> dict:
    """DescribeExport once the export has left InProgress, asserted Completed."""
    seen = _until(lambda: lex.describe_export(exportId=export_id),
                  lambda d: d["exportStatus"] != "InProgress", label, _wait_s(ctx, 180.0))
    assert seen["exportStatus"] == "Completed", (
        f"{label} ended {seen['exportStatus']!r} with reasons {seen.get('failureReasons')!r}"
    )
    return seen


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An export made without a password downloads as a plain zip; after UpdateExport sets one,
    the archive DescribeExport serves has every entry encrypted, holding the same files, each of
    which decrypts under that password to the plain export's content and is refused under another.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_UpdateExport.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-lexpw-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real export password", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-lexpwbot-")
    bot_id = lex.create_bot(
        botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(ctx, lex, bot_id))
    assert _LEX_ID.fullmatch(bot_id), f"CreateBot gave a botId of length {len(bot_id)}"
    status = _until(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s != "Creating", "the bot leaving Creating", _wait_s(ctx, 120.0))
    assert status == "Available", f"the new bot settled at {status!r}"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                           localeId=_LOCALE)["botLocaleStatus"],
           lambda s: s != "Creating", "the locale leaving Creating", _wait_s(ctx, 120.0))
    lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                      intentName="RenewLicence",
                      sampleUtterances=[{"utterance": "renew my fishing licence"}])

    spec = {"botLocaleExportSpecification": {
        "botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}}
    export_id = lex.create_export(resourceSpecification=spec, fileFormat="LexJson")["exportId"]
    ctx.on_cleanup(_undo(lambda: lex.delete_export(exportId=export_id),
                         "ResourceNotFoundException"))
    assert _LEX_ID.fullmatch(export_id), f"CreateExport gave an exportId of length {len(export_id)}"

    first = _fetch(ctx, _finished(ctx, lex, export_id, "the first export")["downloadUrl"])
    plain = zipfile.ZipFile(io.BytesIO(first))
    plain_entries = plain.infolist()
    assert plain_entries, "the export made without a password downloaded an empty archive"
    locked_first = sorted(i.filename for i in plain_entries if i.flag_bits & 0x1)
    assert not locked_first, f"entries encrypted before any password was set: {locked_first!r}"
    names = sorted(i.filename for i in plain_entries)
    manifest_name = next((n for n in names if n.lower().endswith("manifest.json")), None)
    assert manifest_name, f"the plain archive holds no manifest; entries {names!r}"

    password = ctx.unique_name("Pw-")
    updated = lex.update_export(exportId=export_id, filePassword=password)
    assert updated["exportId"] == export_id, "UpdateExport answered for a different exportId"
    assert "filePassword" not in updated, "UpdateExport echoed the password back"
    assert (updated["resourceSpecification"], updated["fileFormat"]) == (spec, "LexJson"), (
        f"UpdateExport answered {updated['resourceSpecification']!r} / {updated['fileFormat']!r}"
    )

    blob = _fetch(ctx, _finished(ctx, lex, export_id, "the updated export")["downloadUrl"])
    locked = zipfile.ZipFile(io.BytesIO(blob))
    # The protected archive wraps the export's files in one top-level folder.
    locked_files = [i for i in locked.infolist() if not i.is_dir()]
    folders = sorted({i.filename.split("/", 1)[0] for i in locked_files})
    assert len(folders) == 1 and all("/" in i.filename for i in locked_files), (
        f"the protected archive's files sit under top-level folders {folders!r}"
    )
    root = folders[0] + "/"
    relocked = sorted(i.filename[len(root):] for i in locked_files)
    assert relocked == names, f"the protected archive holds {relocked!r}, the plain one {names!r}"
    open_entries = sorted(i.filename for i in locked_files if not i.flag_bits & 0x1)
    assert not open_entries, f"files left unencrypted after UpdateExport: {open_entries!r}"
    other = ctx.unique_name("Other-").encode()
    for name in names:
        entry = locked.getinfo(root + name)
        assert _opens(blob, entry, other) is None, (
            f"the protected entry {name!r} passed its integrity check under a different password"
        )
        clear = _opens(blob, entry, password.encode())
        assert clear is not None, f"the protected entry {name!r} was refused under the password"
        original = plain.read(name)
        if name.lower().endswith(".json"):
            clear, original = json.loads(clear), json.loads(original)
        assert clear == original, (
            f"the decrypted {name!r} differs from the plain export's: {clear!r} vs {original!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
