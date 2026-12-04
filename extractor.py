"""Pull investigable indicators (UPI handles, phone numbers, domains) out of free text."""
import re

# name@handle - checked first so the handle's domain-like tail is not read as a website
UPI_RE = re.compile(r"(?<![\w.@-])[a-z0-9][a-z0-9._-]{1,}@[a-z][a-z0-9.-]*[a-z0-9](?![\w@])", re.I)
PHONE_RE = re.compile(r"(?<![\d])(?:\+?91[\s-]?)?(\d{10})(?![\d])")
DOMAIN_RE = re.compile(
    r"(?:https?://)?(?:www\.)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})(?::\d+)?(?:/[^\s]*)?",
    re.I,
)


def extract_indicators(text):
    """Return [{'value', 'type'}] in order of appearance, de-duplicated."""
    text = text or ""
    found, seen = [], set()

    def add(value, kind):
        key = (kind, value)
        if key not in seen:
            seen.add(key)
            found.append({"value": value, "type": kind})

    for m in UPI_RE.finditer(text):
        add(m.group(0).lower(), "upi")
    scrubbed = UPI_RE.sub(" ", text)

    for m in PHONE_RE.finditer(scrubbed):
        add(f"+91-{m.group(1)}", "phone")
    scrubbed = PHONE_RE.sub(" ", scrubbed)

    for m in DOMAIN_RE.finditer(scrubbed):
        add(m.group(1).lower().rstrip("."), "domain")
    return found