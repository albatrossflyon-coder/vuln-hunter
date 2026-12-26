from datetime import datetime, timedelta, timezone


def _dt(s):
    dt = datetime.fromisoformat(
        s[:-1] + "+00:00" if s.endswith("Z") else s
    )
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def judge_name(ecosystem, name, fetch, now):
    """Determine if a package name is "new", "ok", or "unknown".

    Args:
        ecosystem: "pypi" or "npm"
        name: package name
        fetch: function that takes a URL and returns parsed JSON response
        now: datetime object representing current time
    """
    try:
        if ecosystem == "pypi":
            import urllib.parse
            url = f"https://pypi.org/pypi/{urllib.parse.quote(name, safe="@")}/json"
            data = fetch(url)
            stamps = [
                f["upload_time_iso_8601"]
                for files in data.get("releases", {}).values()
                for f in files
            ]
        else:  # npm
            import urllib.parse
            url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe="@")}"
            data = fetch(url)
            stamps = [data.get("time", {}).get("created")]

        if not stamps:
            return "unknown"

        first = min(_dt(s) for s in stamps)

    except Exception:
        return "unknown"

    now_dt = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    if first > now_dt:
        return "unknown"  # future-dated: was falling through to "ok"

    return "new" if now_dt - first < timedelta(days=30) else "ok"  # exactly 30 days -> "ok"
