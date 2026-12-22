/* SPDX-License-Identifier: MIT */
/* Whether the charger gives enough power; see charger.h. */

#include "charger.h"

/* How long a charger has, and how long the battery has to give power, before it is weak. */
#define JUDGE_SECONDS 60u

enum charger_state charger_update(struct charger *c, const struct charger_readings *r,
                                  ULONGLONG now)
{
    if (r->external == KEY_UNKNOWN || r->external == 0) {
        c->state = CHARGER_NONE;
        return CHARGER_NONE;
    }
    if (c->state == CHARGER_NONE || c->port != r->port)
        *c = (struct charger){.state = CHARGER_ENOUGH, .port = r->port, .since = now};

    if (r->power == KEY_UNKNOWN || r->power >= 0 || r->at_limit) {
        c->draining = FALSE;
    } else if (!c->draining) {
        c->draining = TRUE;
        c->drain_since = now;
    }

    if (now - c->since >= JUDGE_SECONDS &&
        (r->tier == 1 || (c->draining && now - c->drain_since >= JUDGE_SECONDS)))
        c->state = CHARGER_WEAK;
    return r->at_limit ? CHARGER_ENOUGH : c->state;
}
