import json
import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

logger = logging.getLogger(__name__)


def _dt(value):
    parsed = datetime.fromisoformat(
        value[:-1] + "+00:00" if value.endswith("Z") else value
    )
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def judge_name(ecosystem, name, fetch, now):
    if ecosystem == "pypi":
        url = f"https://pypi.org/pypi/{quote(name, safe='@')}/json"
    elif ecosystem == "npm":
        url = f"https://registry.npmjs.org/{quote(name, safe='@')}"
    else:
        return "unknown"

    if ecosystem == "npm" and name.startswith("@"):
        scoped_npm = True
    else:
        scoped_npm = False

    try:
        status, text = fetch(url)
        if status == 404:
            return "unknown" if scoped_npm else "missing"
        if status != 200:
            return "unknown"

        data = json.loads(text)
        if ecosystem == "pypi":
            stamps = [
                item["upload_time_iso_8601"]
                for files in data["releases"].values()
                for item in files
            ]
        else:
            stamps = [data["time"]["created"]]
        if not stamps or any(stamp is None for stamp in stamps):
            return "unknown"
        first = min(_dt(stamp) for stamp in stamps)
    except Exception as exc:
        logger.info("Package date check unavailable for %s/%s: %s", ecosystem, name, exc)
        return "unknown"

    now_dt = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    if first > now_dt:
        return "unknown"
    return "new" if now_dt - first < timedelta(days=30) else "ok"
