"""Pinned expanded recognition profile; old processors retain their semantics."""

import re

VERSIONS_V3 = {
    "authrail_redact_text_v3_1": "ed40b299a623ce1fd4410627d8c818acafde12c2f7fdd4af81cff8b192e3316c",
    "authrail_redact_text_v3_2": "b97147c9055421b83c87c77860359d252aee5d41943d20aa23a956f1135312c5",
    "authrail_redact_text_v3_3": "f24527c5aa338e4d9c03aa3a072575fb148524dcc41386df11c12102e09e0314",
    "authrail_redact_text_v3_4": "08f3f3e05c2c325c48a025c7f46e2ba4b9a6fe9eb3607e6dc21ab85e27765704",
    "authrail_redact_text_v3_5": "22bb6e64fbaebb9ef658a446f9c808cfe0a6f0badfb7022929e8cccd055a9b9c",
    "authrail_redact_text_v3_6": "23164d76f736d4fc0288e19ce5b42b8fbb18ce93856aaffb66cb079644258738",
    "authrail_redact_text_v3_7": "59fed272037e9f42bad7b5d44c774d5987499f07fde31067f51ad5bbd0edeeeb",
}
_TOKENS = re.compile(
    "gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-(?:proj-|svcacct-|ant-api[0-9]{2}-)?[A-Za-z0-9_-]{20,200}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,200}|xox[baprs]-[A-Za-z0-9-]{20,200}|AIza[A-Za-z0-9_-]{35}|glpat-[A-Za-z0-9_-]{20,100}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{16,200}|eyJ[A-Za-z0-9_-]{5,200}\\.[A-Za-z0-9_-]{8,500}\\.[A-Za-z0-9_-]{8,500}"
)
_EMAILS = re.compile(
    "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-][A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)
_CARDS = re.compile(r"[0-9](?:[0-9 \t\u00a0-]*[0-9])?")


def redact_targeted_v3(text: str, mask: int) -> str:
    spans: list[tuple[int, int]] = []
    if mask & 1:
        for label in (
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "DSA PRIVATE KEY",
        ):
            opening, closing = f"-----BEGIN {label}-----", f"-----END {label}-----"
            offset = 0
            while offset < len(text):
                start = text.find(opening, offset)
                if start < 0:
                    break
                end = text.find(closing, start + len(opening))
                offset = len(text) if end < 0 else end + len(closing)
                spans.append((start, offset))
        for m in _TOKENS.finditer(text):
            before = text[m.start() - 1] if m.start() else ""
            after = text[m.end()] if m.end() < len(text) else ""
            if not re.fullmatch(r"[A-Za-z0-9_]", before) and not re.fullmatch(
                r"[A-Za-z0-9_]", after
            ):
                spans.append(m.span())
    if mask & 2:
        for m in _EMAILS.finditer(text):
            before = text[m.start() - 1] if m.start() else ""
            after = text[m.end()] if m.end() < len(text) else ""
            if re.fullmatch(r"[A-Za-z0-9._%+@-]", before) or re.fullmatch(r"[A-Za-z0-9_@-]", after):
                continue
            candidate = m.group()
            local, domain = candidate.split("@")
            if (
                len(candidate) <= 254
                and ".." not in local
                and not local.endswith(".")
                and re.fullmatch(
                    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})", domain.rsplit(".", 1)[-1]
                )
            ):
                spans.append(m.span())
    if mask & 4:
        for m in _CARDS.finditer(text):
            digits = (
                m.group().replace(" ", "").replace("-", "").replace("\t", "").replace("\u00a0", "")
            )
            if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
                continue
            total = 0
            for i, c in enumerate(reversed(digits)):
                n = int(c)
                if i % 2:
                    n *= 2
                    if n > 9:
                        n -= 9
                total += n
            if total % 10 == 0:
                spans.append(m.span())
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    output: list[str] = []
    offset = 0
    for start, end in merged:
        output.extend((text[offset:start], "[REDACTED]"))
        offset = end
    output.append(text[offset:])
    return "".join(output)
