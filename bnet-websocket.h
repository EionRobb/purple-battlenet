/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef BNET_WEBSOCKET_H
#define BNET_WEBSOCKET_H

#include <purple.h>

typedef struct BnWebSocket BnWebSocket;
typedef void (*BnWebSocketOpened)(gpointer data);
typedef void (*BnWebSocketMessage)(const guint8 *bytes, gsize length, gpointer data);
typedef void (*BnWebSocketError)(const gchar *message, gpointer data);

BnWebSocket *bn_websocket_connect(PurpleAccount *account, const gchar *host,
	BnWebSocketOpened opened, BnWebSocketMessage message, BnWebSocketError error, gpointer data);
gboolean bn_websocket_send(BnWebSocket *ws, const guint8 *bytes, gsize length);
void bn_websocket_free(BnWebSocket *ws);

#endif
