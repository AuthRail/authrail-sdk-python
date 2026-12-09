"""Version-pinned replacement of recognised sensitive spans."""

import re

VERSIONS = {
    "authrail_redact_text_v2_1": "a6059f5ea2a6e9bc618f2ee7b91238e0b975a11eaff8cdb7368071e4f1056674",
    "authrail_redact_text_v2_2": "05dc6d6f033ad24578c9965dffaddc9e8a66454c9987f1a5dbae0ac14d3bbeb7",
    "authrail_redact_text_v2_3": "2cbbbf7a02c54108dcf18a4f4e348f0c7ad602831b04a83ab1126a24aa5b1516",
    "authrail_redact_text_v2_4": "9d655fd28609d8adc5db8b1db3cf2648d9cc00006fffaf728b60c7889bf01807",
    "authrail_redact_text_v2_5": "6d237e9e396e9d9d871ca95a31873ca4640eac11cbbabcccdaeb6ec564c4f18c",
    "authrail_redact_text_v2_6": "4974dc15a88bf86e0d24dcf6698c6efc1f73dbafc31ca2b3b01cace2213dd839",
    "authrail_redact_text_v2_7": "48ddfd9dd679e92bd7e0ecc569e0680837d64b75373b89852fa5560da7aab403",
}

_TOKENS = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|(?:AKIA|ASIA)[A-Z0-9]{16}"
)
_EMAILS = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)
_CARDS = re.compile(r"[0-9](?:[0-9 -]*[0-9])?")


def redact_targeted_v2(text: str, mask: int) -> str:
    spans: list[tuple[int, int]] = []
    if mask & 1:
        for label in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"):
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
                and re.fullmatch(r"[A-Za-z]{2,63}", domain.rsplit(".", 1)[-1])
            ):
                spans.append(m.span())
    if mask & 4:
        for m in _CARDS.finditer(text):
            digits = m.group().replace(" ", "").replace("-", "")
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
