"""Page observations are untrusted data. They cannot authorize actions."""
from collections import Counter
from urllib.parse import urlsplit
import re

TOPICS = {
    "Security monitoring": {
        "alerts",
        "incidents",
        "detections",
        "threats",
        "malware",
        "siem",
        "security",
        "vulnerabilities",
        "audit",
        "firewall",
    },
    "Log analysis": {
        "search",
        "events",
        "index",
        "sourcetype",
        "statistics",
        "fields",
        "logs",
        "queries",
        "telemetry",
        "eventcode",
    },
    "Financial markets": {
        "markets",
        "finance",
        "stocks",
        "stock",
        "indices",
        "quotes",
        "futures",
        "earnings",
        "shares",
        "dividends",
        "equities",
        "ticker",
        "price",
        "volume",
    },
    "Service health": {
        "uptime",
        "latency",
        "errors",
        "outage",
        "availability",
        "metrics",
        "health",
        "requests",
        "throughput",
        "status",
    },
    "Knowledge base": {
        "documentation",
        "reference",
        "guide",
        "guides",
        "tutorials",
        "api",
        "examples",
        "articles",
        "manual",
    },
    "Work tracking": {
        "tickets",
        "issues",
        "backlog",
        "tasks",
        "milestones",
        "project",
        "projects",
        "assignee",
        "sprint",
    },
    "News": {
        "news",
        "headlines",
        "politics",
        "sports",
        "world",
        "business",
        "breaking",
        "latest",
    },
}
SECTIONS = set(
    "alerts detections events audit incidents cases logs evidence overview dashboards security traffic threats dashboard metrics analytics summary details statistics status health activity reports history timeline trends charts chart markets finance stocks indices equities quotes quote earnings financials news world business latest technology sports research analysis futures currencies sectors commodities prices data docs documentation guide guides reference tutorials examples articles topics categories help issues projects tickets tasks services systems devices inventory assets products catalog datasets workbooks hunting analytics_workspace workspaces endpoints incidents vulnerabilities alerts policies compliance job_manager monitoring overview recommendations cloud exposure posture dependencies readiness backups recovery-status backup-status service-health".split()
)
UNSAFE = re.compile(
    r"(?:^|[^a-z0-9])(?:buy|sell|pay|checkout|signout|sign-in|signin|login|logout|delete|remove|enable|disable|create|reboot|update|reset|unsubscribe|confirm|subscribe|download|edit|revoke|approve|share|send|execute|install|apply|save|trade|order|settings|password|token|secret|auth|credentials|oauth|action|admin|command|submit|export)(?:$|[^a-z0-9])",
    re.I,
)
SECRET = re.compile(
    r"(?i)password|bearer |secret|api.?key|token|[a-z0-9_-]{36,}|[^\s]+@[^\s]+\.[^\s]+|https?://|ignore (?:all|previous)"
)


def same_site(origin, link):
    try:
        u = urlsplit(link)
        return (
            u.scheme == "https"
            and u.netloc
            and "https://" + u.netloc == origin
            and not u.username
            and not u.password
            and not u.fragment
            and not u.query
            and link == u.geturl()
            and not UNSAFE.search(u.path)
            and re.fullmatch(r"/[A-Za-z0-9_./~-]{0,240}", u.path) is not None
            and ".." not in u.path
            and "//" not in u.path
        )
    except ValueError:
        return False


def section(origin, link):
    if not same_site(origin, link):
        return False
    # Only a complete, versioned view identifier. Do not accept arbitrary
    # slugs, query parameters or actions beneath an otherwise safe section.
    if re.fullmatch(r"/views/v[0-9a-f]{8,24}", urlsplit(link).path):
        return True
    parts = urlsplit(link).path.strip("/").split("/")
    if parts and re.fullmatch("[a-z]{2}-[A-Z]{2}", parts[0]):
        parts = parts[1:]
    if (
        parts[:1] == ["app"]
        and len(parts) == 3
        and re.fullmatch("[A-Za-z0-9_-]{1,48}", parts[1])
    ):
        parts = parts[2:]
    if not parts or len(parts) > 4:
        return False
    for i, part in enumerate(parts):
        if part.lower() in SECTIONS:
            continue
        if (
            i
            and parts[i - 1] in ("quote", "stocks")
            and re.fullmatch("[A-Z][A-Z0-9.-]{0,11}", part)
        ):
            continue
        if (
            i
            and parts[i - 1]
            in ("docs", "guide", "articles", "news", "reference", "topics")
            and re.fullmatch("[a-z0-9]+(?:-[a-z0-9]+){1,10}", part)
            and len(part) < 85
        ):
            continue
        return False
    return True


def clean(text):
    v = " ".join(text.split())
    if SECRET.search(v) or not v.isprintable():
        return ""
    return v[:128]


def understand(title, headings, lines, links):
    labels = list(dict.fromkeys(x for h in [title, *headings] if (x := clean(h))))[:6]
    content = list(dict.fromkeys(x for line in lines[:300] if (x := clean(line))))
    words = lambda items: set(re.findall("[a-z]{3,}", " ".join(items).lower()))
    prominent = words(labels)
    tokens = words(content) | prominent
    scores = Counter(
        {
            name: len(tokens & v) + len(prominent & v)
            for name, v in TOPICS.items()
            if len(tokens & v) >= 2
        }
    )
    themes = [k for k, _ in scores.most_common(2)]
    cues = sorted(set().union(*(TOPICS[k] & tokens for k in themes)))
    highlights = [
        x
        for x in content
        if re.search(r"\d", x)
        and (
            re.search(
                r"[$€£%]|\d\s*(ms|seconds?|errors?|failed|open|resolved|events?)\b",
                x,
                re.I,
            )
            or words([x]) & tokens.intersection(cues)
        )
    ][:6]
    changes = []
    for line in content:
        m = re.search(r"([+-]\d+(?:\.\d+)?)%", line)
        if m and len(changes) < 6:
            changes.append(float(m[1]))
    summary = " · ".join(labels[:3]) or "No visible heading"
    if changes:
        summary += f" · Visible signed changes: {sum(n>0 for n in changes)} positive, {sum(n<0 for n in changes)} negative."
    return dict(
        topic=" / ".join(themes) or "Unclassified page",
        summary=summary,
        cues=cues[:10],
        highlights=highlights,
        sections=len(links),
        labels=labels,
        coverage="Visible top frame only; page assertions unverified.",
    )


def rank_links(links, context):
    def score(link):
        topics = set(context["topic"].split(" / "))
        terms = set(urlsplit(link).path.lower().split("/"))
        return len(
            terms.intersection(
                set().union(*(TOPICS.get(topic, set()) for topic in topics))
            )
        ) + int(
            bool(
                terms
                & {"alerts", "incidents", "metrics", "overview", "summary", "status"}
            )
        )

    return sorted(dict.fromkeys(links), key=score, reverse=True)
