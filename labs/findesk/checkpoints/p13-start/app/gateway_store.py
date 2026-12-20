"""The gateway's counters and alerts, kept in PostgreSQL."""
import db


def _ensure(service):
    db.run("INSERT INTO usage_counters (service) VALUES (%s) ON CONFLICT DO NOTHING", service)


def used_today(service):
    _ensure(service)
    return db.rows("SELECT used FROM usage_counters WHERE service = %s AND day = current_date", service)[0]["used"]


def reserve(service, tokens, ceiling):
    """Count `tokens` against the service's daily ceiling. Returns the new total, or None when the call does not fit under the ceiling."""
    # p13: edit here (Part D). This version reads the total, decides, then writes it back as three separate steps.
    # Replace everything down to the end marker.
    used = used_today(service)
    if used + tokens > ceiling:
        return None
    db.run("UPDATE usage_counters SET used = %s WHERE service = %s AND day = current_date", used + tokens, service)
    return used + tokens
    # p13: end of the block to replace (Part D).


def settle(service, reserved, used):
    """The provider answered: replace the reservation by what the provider reported as used."""
    db.run("UPDATE usage_counters SET used = greatest(used - %s + %s, 0) WHERE service = %s AND day = current_date", reserved, used, service)


def release(service, reserved):
    """The call never produced an answer: give the reservation back."""
    settle(service, reserved, 0)


def alert(service, reason):
    """Record one alert for the service today. A second call the same day changes nothing. A service with no owner row is still alerted."""
    db.run("INSERT INTO usage_alerts (service, reason, owner) VALUES (%s, %s, coalesce((SELECT owner FROM services WHERE name = %s), '(no owner)')) "
           "ON CONFLICT DO NOTHING", service, reason, service)
