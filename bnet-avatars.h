/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef BNET_AVATARS_H
#define BNET_AVATARS_H
#include <purple.h>
typedef struct BnAvatars BnAvatars;
BnAvatars *bn_avatars_new(PurpleAccount *account);
void bn_avatars_update(BnAvatars *avatars, const gchar *buddy, guint32 id);
void bn_avatars_free(BnAvatars *avatars);
#endif
