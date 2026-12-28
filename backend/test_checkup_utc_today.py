"""The checkup report labels its date as UTC, so _today must be the UTC date."""

import os
import time
from datetime import datetime, timezone

import checkup


def test_today_is_utc_in_both_extreme_timezones():
    original_tz = os.environ.get("TZ")
    try:
        dates = []
        for zone in ("Pacific/Kiritimati", "Pacific/Pago_Pago"):
            os.environ["TZ"] = zone
            time.tzset()
            dates.append(checkup._today())
    finally:
        if original_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = original_tz
        time.tzset()

    utc_date = datetime.now(timezone.utc).date().isoformat()
    assert dates == [utc_date, utc_date]
