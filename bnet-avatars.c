/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "bnet-avatars.h"
#include <string.h>

#define AVATAR_ORIGIN "https://blzprofile.akamaized.net"
#define AVATAR_MANIFEST AVATAR_ORIGIN "/static/avatar/account/manifest.json"
#define AVATAR_PATH "/static/avatar/hashed/"

struct BnAvatars {
    PurpleAccount *account;
    PurpleUtilFetchUrlData *request;
    GHashTable *hashes, *latest, *attempted;
    gchar *buddy, *hash;
    guint32 id;
    gboolean manifest_attempted;
};

/* The manifest is data, never an arbitrary download URL. Accept only the
 * documented image template and hexadecimal hashes on Blizzard's CDN. */
static GHashTable *
bn_avatar_manifest(const gchar *data, gsize length)
{
    GScanner *scanner = g_scanner_new(NULL);
    GHashTable *hashes = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    gboolean template_ok = FALSE, hashes_ok = FALSE;
    guint depth = 0;
    scanner->config->scan_identifier_1char = TRUE;
    scanner->config->char_2_token = TRUE;
    g_scanner_input_text(scanner, data, length);
    if (g_scanner_get_next_token(scanner) != '{') goto invalid;
    depth = 1;
    while (depth && g_scanner_get_next_token(scanner) != G_TOKEN_EOF) {
        GTokenType token = scanner->token;
        if (token == G_TOKEN_ERROR) goto invalid;
        if (token == '{' || token == '[') depth++;
        else if (token == '}' || token == ']') depth--;
        else if (depth == 1 && token == G_TOKEN_STRING) {
            gboolean is_url = !strcmp(scanner->value.v_string, "avatarUrl");
            gboolean is_hashes = !strcmp(scanner->value.v_string, "avatarHashes");
            if (!is_url && !is_hashes) continue;
            if (g_scanner_get_next_token(scanner) != ':') goto invalid;
            if (is_url) {
                if (template_ok || g_scanner_get_next_token(scanner) != G_TOKEN_STRING ||
                    strcmp(scanner->value.v_string, AVATAR_PATH "{avatarId}.jpg")) goto invalid;
                template_ok = TRUE;
            } else {
                if (hashes_ok || g_scanner_get_next_token(scanner) != '{') goto invalid;
                while (g_scanner_peek_next_token(scanner) != '}') {
                    guint64 id;
                    gchar *end;
                    const gchar *hash;
                    if (g_scanner_get_next_token(scanner) != G_TOKEN_STRING) goto invalid;
                    if (!*scanner->value.v_string) goto invalid;
                    id = g_ascii_strtoull(scanner->value.v_string, &end, 10);
                    if (*end || id > G_MAXUINT32) goto invalid;
                    if (g_scanner_get_next_token(scanner) != ':' ||
                        g_scanner_get_next_token(scanner) != G_TOKEN_STRING) goto invalid;
                    hash = scanner->value.v_string;
                    if (strlen(hash) != 32 || strspn(hash, "0123456789abcdefABCDEF") != 32) goto invalid;
                    g_hash_table_insert(hashes, GUINT_TO_POINTER((guint32)id), g_ascii_strdown(hash, -1));
                    if (g_scanner_peek_next_token(scanner) == ',') g_scanner_get_next_token(scanner);
                    else if (g_scanner_peek_next_token(scanner) != '}') goto invalid;
                }
                g_scanner_get_next_token(scanner);
                hashes_ok = TRUE;
            }
        }
    }
    if (depth || !template_ok || !hashes_ok || g_scanner_get_next_token(scanner) != G_TOKEN_EOF) goto invalid;
    g_scanner_destroy(scanner);
    return hashes;
invalid:
    g_scanner_destroy(scanner);
    g_hash_table_unref(hashes);
    return NULL;
}

static void bn_avatars_pump(BnAvatars *avatars);

static void
bn_avatar_received(PurpleUtilFetchUrlData *request, gpointer data,
    const gchar *bytes, gsize length, const gchar *error)
{
    BnAvatars *avatars = data;
    guint32 latest = GPOINTER_TO_UINT(g_hash_table_lookup(avatars->latest, avatars->buddy));
    avatars->request = NULL;
    if (!error && bytes && length >= 3 && (guchar)bytes[0] == 0xff &&
        (guchar)bytes[1] == 0xd8 && (guchar)bytes[2] == 0xff && latest == avatars->id &&
        purple_find_buddy(avatars->account, avatars->buddy))
        purple_buddy_icons_set_for_user(avatars->account, avatars->buddy,
            g_memdup(bytes, length), length, avatars->hash);
    g_free(avatars->buddy); avatars->buddy = NULL;
    g_free(avatars->hash); avatars->hash = NULL;
    bn_avatars_pump(avatars);
}

static void
bn_manifest_received(PurpleUtilFetchUrlData *request, gpointer data,
    const gchar *bytes, gsize length, const gchar *error)
{
    BnAvatars *avatars = data;
    avatars->request = NULL;
    if (!error && bytes) avatars->hashes = bn_avatar_manifest(bytes, length);
    if (avatars->hashes) bn_avatars_pump(avatars);
    else purple_debug_warning("battlenet", "Could not load the public avatar manifest\n");
}

static void
bn_avatars_pump(BnAvatars *avatars)
{
    GHashTableIter iter;
    gpointer tag, value;
    if (avatars->request || !avatars->hashes) return;
    g_hash_table_iter_init(&iter, avatars->latest);
    while (g_hash_table_iter_next(&iter, &tag, &value)) {
        const gchar *hash;
        PurpleBuddy *buddy;
        gchar *url;
        if (g_hash_table_lookup(avatars->attempted, tag) == value) continue;
        g_hash_table_replace(avatars->attempted, g_strdup(tag), value);
        hash = g_hash_table_lookup(avatars->hashes, value);
        buddy = purple_find_buddy(avatars->account, tag);
        if (!hash || !buddy || !g_strcmp0(hash, purple_buddy_icons_get_checksum_for_user(buddy))) continue;
        avatars->id = GPOINTER_TO_UINT(value);
        avatars->buddy = g_strdup(tag);
        avatars->hash = g_strdup(hash);
        url = g_strdup_printf(AVATAR_ORIGIN AVATAR_PATH "%s.jpg", hash);
        avatars->request = purple_util_fetch_url_request_len_with_account(avatars->account,
            url, TRUE, NULL, FALSE, NULL, FALSE, 2 << 20, bn_avatar_received, avatars);
        g_free(url);
        if (avatars->request) return;
        g_free(avatars->buddy); avatars->buddy = NULL;
        g_free(avatars->hash); avatars->hash = NULL;
    }
}

BnAvatars *
bn_avatars_new(PurpleAccount *account)
{
    BnAvatars *avatars = g_new0(BnAvatars, 1);
    avatars->account = account;
    avatars->latest = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    avatars->attempted = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    return avatars;
}

void
bn_avatars_update(BnAvatars *avatars, const gchar *buddy, guint32 id)
{
    if (id <= 1) {
        g_hash_table_remove(avatars->latest, buddy);
        g_hash_table_remove(avatars->attempted, buddy);
        purple_buddy_icons_set_for_user(avatars->account, buddy, NULL, 0, NULL);
        return;
    }
    g_hash_table_replace(avatars->latest, g_strdup(buddy), GUINT_TO_POINTER(id));
    if (!avatars->manifest_attempted) {
        avatars->manifest_attempted = TRUE;
        avatars->request = purple_util_fetch_url_request_len_with_account(avatars->account,
            AVATAR_MANIFEST, TRUE, NULL, FALSE, NULL, FALSE, 4 << 20, bn_manifest_received, avatars);
    } else bn_avatars_pump(avatars);
}

void
bn_avatars_free(BnAvatars *avatars)
{
    if (!avatars) return;
    if (avatars->request) purple_util_fetch_url_cancel(avatars->request);
    if (avatars->hashes) g_hash_table_unref(avatars->hashes);
    g_hash_table_unref(avatars->latest);
    g_hash_table_unref(avatars->attempted);
    g_free(avatars->buddy);
    g_free(avatars->hash);
    g_free(avatars);
}
