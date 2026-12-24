/* SPDX-License-Identifier: GPL-3.0-or-later */
#undef NDEBUG
#include <assert.h>
#include "../bnet-avatars.c"

static PurpleUtilFetchUrlCallback callback;
static gpointer callback_data;
static guint requests, icons, cancelled;
static gchar *last_url;

PurpleUtilFetchUrlData *purple_util_fetch_url_request_len_with_account(PurpleAccount *account,
    const gchar *url, gboolean full, const gchar *agent, gboolean http11,
    const gchar *request, gboolean headers, gssize max, PurpleUtilFetchUrlCallback cb, gpointer data)
{
    requests++;
    g_free(last_url); last_url = g_strdup(url);
    callback = cb; callback_data = data;
    return (PurpleUtilFetchUrlData *)1;
}
void purple_util_fetch_url_cancel(PurpleUtilFetchUrlData *data) { cancelled++; }
PurpleBuddy *purple_find_buddy(PurpleAccount *account, const char *name) { return (PurpleBuddy *)1; }
const char *purple_buddy_icons_get_checksum_for_user(PurpleBuddy *buddy) { return NULL; }
void purple_buddy_icons_set_for_user(PurpleAccount *account, const char *name,
    void *data, size_t length, const char *checksum)
{
    icons++;
    g_free(data);
}
void purple_debug_warning(const char *category, const char *format, ...) { }

static const gchar manifest[] = "{\"avatarUrl\":\"/static/avatar/hashed/{avatarId}.jpg\","
    "\"avatarHashes\":{\"11\":\"0123456789abcdef0123456789abcdef\","
    "\"12\":\"abcdef0123456789abcdef0123456789\"},\"metadata\":{\"nested\":[1,2]}}";

int main(int argc, char **argv)
{
    BnAvatars *avatars;
    GHashTable *hashes = bn_avatar_manifest(manifest, strlen(manifest));
    const gchar jpeg[] = {(gchar)0xff, (gchar)0xd8, (gchar)0xff, 0};
    assert(hashes && g_hash_table_size(hashes) == 2);
    g_hash_table_unref(hashes);
    assert(!bn_avatar_manifest("{}", 2));
    assert(!bn_avatar_manifest(manifest, 20));
    if (argc > 1) {
        gchar *live;
        gsize length;
        assert(g_file_get_contents(argv[1], &live, &length, NULL));
        hashes = bn_avatar_manifest(live, length);
        assert(hashes && g_hash_table_size(hashes) > 0);
        g_hash_table_unref(hashes);
        g_free(live);
    }
    avatars = bn_avatars_new((PurpleAccount *)1);
    bn_avatars_update(avatars, "Buddy#1234", 11);
    assert(requests == 1 && !strcmp(last_url, AVATAR_MANIFEST));
    callback(NULL, callback_data, manifest, strlen(manifest), NULL);
    assert(requests == 2 && strstr(last_url, "0123456789abcdef0123456789abcdef.jpg"));
    bn_avatars_update(avatars, "Buddy#1234", 12);
    assert(requests == 2); /* one picture at a time */
    callback(NULL, callback_data, jpeg, sizeof(jpeg), NULL);
    assert(icons == 0 && requests == 3); /* stale image discarded */
    callback(NULL, callback_data, jpeg, sizeof(jpeg), NULL);
    assert(icons == 1);
    bn_avatars_update(avatars, "Buddy#1234", 12);
    assert(requests == 3); /* unchanged IDs do not redownload */
    bn_avatars_update(avatars, "Buddy#1234", 1);
    assert(icons == 2); /* default removes the cached custom picture */
    bn_avatars_update(avatars, "Buddy#1234", 11);
    bn_avatars_free(avatars);
    assert(cancelled == 1);
    g_free(last_url);
    puts("Battle.net avatar fixtures passed");
    return 0;
}
