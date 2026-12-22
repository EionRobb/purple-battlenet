/* SPDX-License-Identifier: GPL-3.0-or-later */
#undef NDEBUG /* Fixture checks must run even with release CFLAGS. */
/* Exercise the transport with a scripted TLS stream and event loop. */
#include <assert.h>
#include "../bnet-websocket.c"

static PurpleSslConnection fake_tls;
static const guint8 *receive_bytes;
static gsize receive_length;
static GByteArray *sent;
static PurpleSslInputFunction connected_cb, readable_cb;
static PurpleInputFunction writable_cb;
static gpointer socket_data;
static guint opened, received, errors, closed;
static gboolean stall_write;

PurpleSslConnection *
purple_ssl_connect(PurpleAccount *account, const char *host, int port,
	PurpleSslInputFunction connect, PurpleSslErrorFunction error, void *data)
{
	assert(port == 1119);
	connected_cb = connect;
	socket_data = data;
	return &fake_tls;
}

void purple_ssl_input_add(PurpleSslConnection *tls, PurpleSslInputFunction cb, void *data) { readable_cb = cb; }
void purple_ssl_close(PurpleSslConnection *tls) { ++closed; }
const gchar *purple_ssl_strerror(PurpleSslErrorType error) { return "TLS error"; }
guint purple_timeout_add_seconds(guint seconds, GSourceFunc cb, gpointer data) { return 1; }
gboolean purple_timeout_remove(guint handle) { return TRUE; }
guint purple_input_add(int fd, PurpleInputCondition cond, PurpleInputFunction cb, gpointer data)
{
	assert(cond == PURPLE_INPUT_WRITE);
	writable_cb = cb;
	return 2;
}
gboolean purple_input_remove(guint handle) { writable_cb = NULL; return TRUE; }

size_t purple_ssl_read(PurpleSslConnection *tls, void *buffer, size_t length)
{
	if (!receive_length) {
		errno = EAGAIN;
		return (size_t)-1;
	}
	length = MIN(length, receive_length);
	memcpy(buffer, receive_bytes, length);
	receive_bytes += length;
	receive_length -= length;
	return length;
}

size_t purple_ssl_write(PurpleSslConnection *tls, const void *buffer, size_t length)
{
	if (stall_write) {
		errno = EAGAIN;
		return (size_t)-1;
	}
	length = MIN(length, 3);
	g_byte_array_append(sent, buffer, length);
	return length;
}

static void on_open(gpointer data) { ++opened; }
static void on_error(const gchar *why, gpointer data) { ++errors; }
static void on_message(const guint8 *bytes, gsize length, gpointer data)
{
	assert(length == 4 && !memcmp(bytes, "test", 4));
	++received;
}

static void feed(const void *bytes, gsize length)
{
	receive_bytes = bytes;
	receive_length = length;
	readable_cb(socket_data, &fake_tls, PURPLE_INPUT_READ);
}

int main(void)
{
	const guint8 binary_start[] = {0x02, 2, 't', 'e'};
	const guint8 rest[] = {0x89, 1, '!', 0x80, 2, 's', 't'};
	const guint8 oversize[] = {0x82, 127, 0, 0, 0, 0, 0, 0x20, 0, 0};
	BnWebSocket *ws;
	gchar *upgrade;
	gsize i;
	assert(ws_headers_valid("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
		"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Protocol: v1.rpc.battle.net\r\n"
		"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
	assert(!ws_headers_valid("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
		"Connection: Upgrade\r\nSec-WebSocket-Accept: some-key", "some-key"));
	sent = g_byte_array_new();
	ws = bn_websocket_connect(NULL, "us.actual.battle.net", on_open, on_message, on_error, NULL);
	assert(ws && connected_cb);
	connected_cb(socket_data, &fake_tls, PURPLE_INPUT_WRITE);
	stall_write = TRUE;
	writable_cb(socket_data, 0, PURPLE_INPUT_WRITE);
	assert(writable_cb && sent->len == 0);
	stall_write = FALSE;
	writable_cb(socket_data, 0, PURPLE_INPUT_WRITE);
	assert(writable_cb == NULL);
	assert(g_strstr_len((const gchar *)sent->data, sent->len, "Host: us.actual.battle.net:1119\r\n"));
	g_byte_array_set_size(sent, 0);
	upgrade = g_strdup_printf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
		"Connection: Upgrade\r\nSec-WebSocket-Protocol: v1.rpc.battle.net\r\n"
		"Sec-WebSocket-Accept: %s\r\n\r\n", ws->accept);
	for (i = 0; i < strlen(upgrade); i++) feed(upgrade + i, 1);
	g_free(upgrade);
	assert(opened == 1 && errors == 0);
	feed(binary_start, sizeof(binary_start));
	assert(received == 0);
	feed(rest, sizeof(rest));
	assert(received == 1 && errors == 0);
	writable_cb(socket_data, 0, PURPLE_INPUT_WRITE);
	assert(sent->len == 7 && sent->data[0] == 0x8a && sent->data[1] == 0x81);
	assert((sent->data[2] ^ sent->data[6]) == '!');
	feed(oversize, sizeof(oversize));
	assert(errors == 1 && closed == 1);
	bn_websocket_free(ws);
	assert(closed == 1);
	g_byte_array_free(sent, TRUE);
	puts("Battle.net WebSocket fixtures passed");
	return 0;
}
