"""detect-document-text-password-protected-pdf-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-document-text-password-protected-pdf-rejected"
GROUP = "document-format"
SERVICES = ["textract"]

# PDF 1.7 (ISO 32000-1) 7.6.3.3, Algorithm 2: the 32-byte password padding string.
_PASSWORD_PAD = bytes.fromhex("28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A")
_DOC_ID = bytes.fromhex("5f1c0e9a33d24b7c8a6e2f4410b9c7d1")
_PERMISSIONS = -3904


def _arc4(key: bytes, data: bytes) -> bytes:
    box = list(range(256))
    j = 0
    for i in range(256):
        j = (j + box[i] + key[i % len(key)]) & 0xFF
        box[i], box[j] = box[j], box[i]
    out, i, j = bytearray(), 0, 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + box[i]) & 0xFF
        box[i], box[j] = box[j], box[i]
        out.append(byte ^ box[(box[i] + box[j]) & 0xFF])
    return bytes(out)


def _padded(password: bytes) -> bytes:
    return (password + _PASSWORD_PAD)[:32]


def _locked_pdf(user_password: bytes, line: str) -> bytes:
    """A one-page PDF under the Standard security handler, revision 2, 40-bit RC4."""
    owner_value = _arc4(hashlib.md5(_padded(b"owner-secret")).digest()[:5], _padded(user_password))
    file_key = hashlib.md5(
        _padded(user_password)
        + owner_value
        + _PERMISSIONS.to_bytes(4, "little", signed=True)
        + _DOC_ID
    ).digest()[:5]
    user_value = _arc4(file_key, _PASSWORD_PAD)
    content_obj = 4
    obj_key = hashlib.md5(file_key + content_obj.to_bytes(3, "little") + b"\x00\x00").digest()[:10]
    stream = _arc4(obj_key, f"BT /F1 40 Tf 72 680 Td ({line}) Tj ET".encode())
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R"
        b" /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Filter /Standard /V 1 /R 2 /O <%s> /U <%s> /P %d >>"
        % (owner_value.hex().encode(), user_value.hex().encode(), _PERMISSIONS),
    ]
    doc = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(bodies, start=1):
        offsets.append(len(doc))
        doc += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref_at = len(doc)
    doc += b"xref\n0 %d\n0000000000 65535 f \n" % (len(bodies) + 1)
    doc += b"".join(b"%010d 00000 n \n" % off for off in offsets)
    ident = _DOC_ID.hex().encode()
    doc += (
        b"trailer\n<< /Size %d /Root 1 0 R /Encrypt 6 0 R /ID [<%s> <%s>] >>\n"
        % (len(bodies) + 1, ident, ident)
    )
    doc += b"startxref\n%d\n%%%%EOF\n" % xref_at
    return bytes(doc)


def _refusal_of(request):
    """(code, message) from the ClientError ``request`` raises; success raises AssertionError."""
    try:
        reply = request()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the document was accepted: {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectDocumentText refuses a PDF that needs a user password with UnsupportedDocumentException,
    while the same encrypted PDF with an empty user password is decrypted and its text read.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/limits-document.html
    """
    tx = ctx.client("textract")
    open_doc = tx.detect_document_text(Document={"Bytes": _locked_pdf(b"", "Harbor ledger")})
    assert open_doc["DocumentMetadata"]["Pages"] == 1, f"metadata {open_doc['DocumentMetadata']!r}"
    lines = [b["Text"] for b in open_doc["Blocks"] if b["BlockType"] == "LINE"]
    assert lines == ["Harbor ledger"], f"an empty-password PDF read as lines {lines!r}"

    locked = _locked_pdf(b"tide-7", "Harbor ledger")
    got = _refusal_of(lambda: tx.detect_document_text(Document={"Bytes": locked}))
    assert got == ("UnsupportedDocumentException", "Request has unsupported document format"), (
        f"a password-protected PDF answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
