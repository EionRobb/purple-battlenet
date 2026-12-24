/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef BNET_PRESENCE_H
#define BNET_PRESENCE_H
#include <glib.h>

typedef struct {
    gboolean away;
    gboolean offline;
} BnGamePresence;

/* games contains the account's online game entities, indexed by field ID.
 * Unknown game state must not make a partially loaded account look idle. */
static const gchar *
bn_presence_status(GHashTable *games, GHashTable *known, gboolean away, gboolean busy)
{
    GHashTableIter iter;
    gpointer entity;
    guint online = 0;
    gboolean idle = TRUE;
    g_hash_table_iter_init(&iter, games);
    while (g_hash_table_iter_next(&iter, NULL, &entity)) {
        BnGamePresence *game = g_hash_table_lookup(known, entity);
        if (game && game->offline) continue;
        online++;
        if (!game || !game->away) idle = FALSE;
    }
    if (!online) return "offline";
    if (busy) return "busy-set";
    if (away || idle) return "away-set";
    return "online";
}
#endif
