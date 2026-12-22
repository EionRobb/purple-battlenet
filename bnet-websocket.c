/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "bnet-websocket.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

#define WS_LIMIT (1u << 20)
#define WS_HEADER_LIMIT 8192
#define WS_PORT 1119
#define WS_PROTOCOL "v1.rpc.battle.net"

struct BnWebSocket {
	PurpleSslConnection *tls;
	GByteArray *input, *message;
	GQueue output;
	gsize written, queued;
	guint write_watch, timeout, refs;
	gboolean upgraded, fragmented;
	gchar *accept;
	BnWebSocketOpened opened;
	BnWebSocketMessage received;
	BnWebSocketError error;
	gpointer data;
};

static gboolean
ws_random(guint8 *bytes, gsize length)
{
#ifdef _WIN32
	HCRYPTPROV provider;
	gboolean ok;
	if (!CryptAcquireContext(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
		return FALSE;
	ok = CryptGenRandom(provider, (DWORD)length, bytes) != 0;
	CryptReleaseContext(provider, 0);
	return ok;
#else
	FILE *random = fopen("/dev/urandom", "rb");
	gboolean ok;
	if (!random) return FALSE;
	ok = fread(bytes, 1, length, random) == length;
	fclose(random);
	return ok;
#endif
}

static void
ws_stop(BnWebSocket *ws)
{
	if (ws->timeout) purple_timeout_remove(ws->timeout);
	if (ws->write_watch) purple_input_remove(ws->write_watch);
	ws->timeout = ws->write_watch = 0;
	if (ws->tls) {
		purple_ssl_close(ws->tls);
		ws->tls = NULL;
	}
}

static void
ws_unref(BnWebSocket *ws)
{
	if (--ws->refs) return;
	while (!g_queue_is_empty(&ws->output))
		g_byte_array_free(g_queue_pop_head(&ws->output), TRUE);
	g_byte_array_free(ws->input, TRUE);
	g_byte_array_free(ws->message, TRUE);
	g_free(ws->accept);
	g_free(ws);
}

void
bn_websocket_free(BnWebSocket *ws)
{
	if (!ws) return;
	ws_stop(ws);
	ws_unref(ws);
}

static void
ws_fail(BnWebSocket *ws, const gchar *message)
{
	ws_stop(ws);
	ws->error(message, ws->data);
}

static gboolean
ws_timed_out(gpointer data)
{
	BnWebSocket *ws = data;
	ws->timeout = 0;
	ws_fail(ws, "Battle.net WebSocket handshake timed out");
	return FALSE;
}

static gboolean
ws_would_block(void)
{
	if (errno == EAGAIN || errno == EINTR) return TRUE;
#ifdef EWOULDBLOCK
	if (errno == EWOULDBLOCK) return TRUE;
#endif
	return FALSE;
}

static void
ws_writable(gpointer data, gint fd, PurpleInputCondition cond)
{
	BnWebSocket *ws = data;
	while (!g_queue_is_empty(&ws->output)) {
		GByteArray *packet = g_queue_peek_head(&ws->output);
		gssize count = (gssize)purple_ssl_write(ws->tls, packet->data + ws->written,
			packet->len - ws->written);
		if (count <= 0) {
			if (count == 0 || !ws_would_block()) ws_fail(ws, "Battle.net WebSocket write failed");
			return;
		}
		ws->written += count;
		if (ws->written == packet->len) {
			ws->queued -= packet->len;
			g_byte_array_free(g_queue_pop_head(&ws->output), TRUE);
			ws->written = 0;
		}
	}
	if (ws->write_watch) purple_input_remove(ws->write_watch);
	ws->write_watch = 0;
}

static void
ws_queue(BnWebSocket *ws, GByteArray *packet)
{
	ws->queued += packet->len;
	g_queue_push_tail(&ws->output, packet);
	if (!ws->write_watch)
		ws->write_watch = purple_input_add(ws->tls->fd, PURPLE_INPUT_WRITE, ws_writable, ws);
}

static gboolean
ws_send(BnWebSocket *ws, guint8 opcode, const guint8 *bytes, gsize length)
{
	guint8 header[14], mask[4];
	gsize i, n = 2;
	GByteArray *packet;
	if (!ws || !ws->tls || !ws->upgraded || length > WS_LIMIT || ws->queued > 2 * WS_LIMIT)
		return FALSE;
	if (!ws_random(mask, sizeof(mask))) return FALSE;
	header[0] = 0x80 | opcode;
	if (length < 126) header[1] = 0x80 | (guint8)length;
	else if (length <= G_MAXUINT16) {
		header[1] = 0xfe;
		header[n++] = (guint8)(length >> 8);
		header[n++] = (guint8)length;
	} else {
		guint64 big = GUINT64_TO_BE((guint64)length);
		header[1] = 0xff;
		memcpy(header + n, &big, 8);
		n += 8;
	}
	memcpy(header + n, mask, sizeof(mask));
	n += sizeof(mask);
	packet = g_byte_array_sized_new(n + length);
	g_byte_array_append(packet, header, n);
	g_byte_array_set_size(packet, n + length);
	for (i = 0; i < length; i++) packet->data[n + i] = bytes[i] ^ mask[i % 4];
	ws_queue(ws, packet);
	return TRUE;
}

gboolean
bn_websocket_send(BnWebSocket *ws, const guint8 *bytes, gsize length)
{
	return ws_send(ws, 2, bytes, length);
}

static gboolean
ws_has_token(const gchar *value, const gchar *token)
{
	gchar **tokens = g_strsplit(value, ",", -1);
	guint i;
	gboolean found = FALSE;
	for (i = 0; tokens[i]; i++) {
		if (g_ascii_strcasecmp(g_strstrip(tokens[i]), token) == 0) found = TRUE;
	}
	g_strfreev(tokens);
	return found;
}

static gboolean
ws_headers_valid(const gchar *headers, const gchar *accept)
{
	gchar **lines = g_strsplit(headers, "\r\n", -1);
	gboolean upgrade = FALSE, connection = FALSE, key = FALSE, protocol = FALSE;
	guint i;
	if (!g_str_has_prefix(lines[0], "HTTP/1.1 101 ")) goto invalid;
	for (i = 1; lines[i]; i++) {
		gchar *name = lines[i], *value = strchr(name, ':');
		if (!value || g_ascii_isspace(*name)) goto invalid;
		*value++ = '\0';
		value = g_strstrip(value);
		if (!g_ascii_strcasecmp(name, "Upgrade")) upgrade |= ws_has_token(value, "websocket");
		else if (!g_ascii_strcasecmp(name, "Connection")) connection |= ws_has_token(value, "upgrade");
		else if (!g_ascii_strcasecmp(name, "Sec-WebSocket-Accept")) {
			if (key || strcmp(accept, value)) goto invalid;
			key = TRUE;
		} else if (!g_ascii_strcasecmp(name, "Sec-WebSocket-Protocol")) {
			if (protocol || strcmp(WS_PROTOCOL, value)) goto invalid;
			protocol = TRUE;
		} else if (!g_ascii_strcasecmp(name, "Sec-WebSocket-Extensions")) goto invalid;
	}
	g_strfreev(lines);
	return upgrade && connection && key && protocol;
invalid:
	g_strfreev(lines);
	return FALSE;
}

/* Consume complete frames, leaving partial reads in input. A control frame
 * may arrive between any two fragments of a binary RPC message. */
static void
ws_process(BnWebSocket *ws)
{
	if (!ws->upgraded) {
		gchar *headers, *end;
		gsize length = MIN(ws->input->len, WS_HEADER_LIMIT);
		if (!length) return;
		end = g_strstr_len((gchar *)ws->input->data, length, "\r\n\r\n");
		if (!end) {
			if (length == WS_HEADER_LIMIT) ws_fail(ws, "Battle.net WebSocket response headers are too large");
			return;
		}
		length = end - (gchar *)ws->input->data;
		headers = g_strndup((gchar *)ws->input->data, length);
		if (!ws_headers_valid(headers, ws->accept)) {
			g_free(headers);
			ws_fail(ws, "Battle.net rejected the WebSocket upgrade");
			return;
		}
		g_free(headers);
		g_byte_array_remove_range(ws->input, 0, length + 4);
		ws->upgraded = TRUE;
		purple_timeout_remove(ws->timeout);
		ws->timeout = 0;
		ws->opened(ws->data);
	}
	while (ws->tls && ws->input->len >= 2) {
		const guint8 *p = ws->input->data;
		gboolean final = (p[0] & 0x80) != 0;
		guint8 opcode = p[0] & 0x0f, size = p[1] & 0x7f;
		guint64 length = size;
		gsize header = 2;
		guint i;
		if ((p[0] & 0x70) || (p[1] & 0x80) || (opcode >= 8 && (!final || size > 125))) goto invalid;
		if (size >= 126) {
			header += size == 126 ? 2 : 8;
			if (ws->input->len < header) return;
			length = 0;
			for (i = 2; i < header; i++) length = (length << 8) | p[i];
			if (length < (size == 126 ? 126 : 65536)) goto invalid;
		}
		if (length > WS_LIMIT) goto invalid;
		if (ws->input->len < header + length) return;
		if (opcode == 8) {
			if (length == 1) goto invalid;
			ws_fail(ws, "Battle.net closed the WebSocket");
			return;
		} else if (opcode == 9) {
			if (!ws_send(ws, 10, p + header, length)) goto invalid;
		} else if (opcode == 2 || opcode == 0) {
			if ((opcode == 0) != ws->fragmented || length > WS_LIMIT - ws->message->len) goto invalid;
			g_byte_array_append(ws->message, p + header, length);
			ws->fragmented = !final;
			if (final) {
				ws->received(ws->message->data, ws->message->len, ws->data);
				g_byte_array_set_size(ws->message, 0);
			}
		} else if (opcode != 10) goto invalid;
		g_byte_array_remove_range(ws->input, 0, header + length);
	}
	return;
invalid:
	ws_fail(ws, "Invalid Battle.net WebSocket frame");
}

static void
ws_readable(gpointer data, PurpleSslConnection *tls, PurpleInputCondition cond)
{
	BnWebSocket *ws = data;
	guint8 buffer[8192];
	ws->refs++; /* The protocol can close the connection from a callback. */
	while (ws->tls) {
		gssize count = (gssize)purple_ssl_read(tls, buffer, sizeof(buffer));
		if (count <= 0) {
			if (count == 0 || !ws_would_block()) ws_fail(ws, "Battle.net TLS connection closed");
			break;
		}
		g_byte_array_append(ws->input, buffer, count);
		ws_process(ws);
	}
	ws_unref(ws);
}

static void
ws_tls_connected(gpointer data, PurpleSslConnection *tls, PurpleInputCondition cond)
{
	BnWebSocket *ws = data;
	purple_ssl_input_add(tls, ws_readable, ws);
	ws->write_watch = purple_input_add(tls->fd, PURPLE_INPUT_WRITE, ws_writable, ws);
}

static void
ws_tls_failed(PurpleSslConnection *tls, PurpleSslErrorType error, gpointer data)
{
	BnWebSocket *ws = data;
	ws->tls = NULL; /* libpurple closes it after this callback. */
	ws_fail(ws, purple_ssl_strerror(error));
}

BnWebSocket *
bn_websocket_connect(PurpleAccount *account, const gchar *host, BnWebSocketOpened opened,
	BnWebSocketMessage message, BnWebSocketError error, gpointer data)
{
	BnWebSocket *ws;
	gchar *key, *seed, *request;
	guint8 nonce[16], digest[20];
	gsize length = sizeof(digest);
	GChecksum *sha1;
	GByteArray *packet;
	if (!host || !*host || strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != strlen(host))
		return NULL;
	if (!ws_random(nonce, sizeof(nonce))) return NULL;
	key = g_base64_encode(nonce, sizeof(nonce));
	seed = g_strconcat(key, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", NULL);
	sha1 = g_checksum_new(G_CHECKSUM_SHA1);
	g_checksum_update(sha1, (const guint8 *)seed, strlen(seed));
	g_checksum_get_digest(sha1, digest, &length);
	g_checksum_free(sha1);
	g_free(seed);
	request = g_strdup_printf("GET / HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
		"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n"
		"Sec-WebSocket-Protocol: " WS_PROTOCOL "\r\n\r\n", host, WS_PORT, key);
	g_free(key);
	ws = g_new0(BnWebSocket, 1);
	ws->refs = 1;
	ws->input = g_byte_array_new();
	ws->message = g_byte_array_new();
	ws->accept = g_base64_encode(digest, length);
	ws->opened = opened;
	ws->received = message;
	ws->error = error;
	ws->data = data;
	packet = g_byte_array_new();
	g_byte_array_append(packet, (const guint8 *)request, strlen(request));
	ws->queued = packet->len;
	g_queue_push_tail(&ws->output, packet);
	g_free(request);
	ws->tls = purple_ssl_connect(account, host, WS_PORT, ws_tls_connected, ws_tls_failed, ws);
	if (!ws->tls) {
		ws_unref(ws);
		return NULL;
	}
	ws->timeout = purple_timeout_add_seconds(20, ws_timed_out, ws);
	return ws;
}
