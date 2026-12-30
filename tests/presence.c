/* SPDX-License-Identifier: GPL-3.0-or-later */
#undef NDEBUG
#include <assert.h>
#include <string.h>
#include "../bnet-presence.h"

int main(void)
{
    GHashTable *games = g_hash_table_new(g_direct_hash, g_direct_equal);
    GHashTable *known = g_hash_table_new(g_direct_hash, g_direct_equal);
    BnGamePresence launcher = {FALSE, FALSE}, game = {TRUE, FALSE};
    assert(!strcmp(bn_presence_status(games, known, TRUE, TRUE), "offline"));
    g_hash_table_insert(games, GINT_TO_POINTER(1), GINT_TO_POINTER(10));
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "online"));
    g_hash_table_insert(known, GINT_TO_POINTER(10), &launcher);
    launcher.away = TRUE;
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "away-set"));
    g_hash_table_insert(games, GINT_TO_POINTER(2), GINT_TO_POINTER(20));
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "online"));
    g_hash_table_insert(known, GINT_TO_POINTER(20), &game);
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "away-set"));
    game.away = FALSE;
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "online"));
    assert(!strcmp(bn_presence_status(games, known, TRUE, FALSE), "away-set"));
    assert(!strcmp(bn_presence_status(games, known, TRUE, TRUE), "busy-set"));
    game.offline = TRUE;
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "away-set"));
    launcher.away = FALSE; /* CLEAR the game's away field. */
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "online"));
    launcher.offline = TRUE;
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "offline"));
    g_hash_table_remove_all(games);
    assert(!strcmp(bn_presence_status(games, known, FALSE, FALSE), "offline"));
    g_hash_table_unref(games);
    g_hash_table_unref(known);
    g_print("Battle.net presence fixtures passed\n");
    return 0;
}
