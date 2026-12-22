/* SPDX-License-Identifier: GPL-3.0-or-later */
#undef NDEBUG /* Fixture checks must run even with release CFLAGS. */
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include "bnet/rpc.pb-c.h"
#include "bnet/connection_service.pb-c.h"
#include "bnet/social_v2.pb-c.h"

int main(void)
{
    /* openbnet bgs::frame(CONNECTION, CONNECT, 0, [0x18, 1]). */
    static const unsigned char header_wire[] = {
        0x08, 0x00, 0x10, 0x01, 0x18, 0x00, 0x28, 0x02,
        0x5d, 0x91, 0x69, 0x44, 0x65
    };
    static const unsigned char connect_wire[] = {0x18, 1};
    /* whisper::send: recipient 42, SendOptions { text: "Hi" }. */
    static const unsigned char whisper_wire[] = {8, 42, 18, 4, 10, 2, 'H', 'i'};
    static const unsigned char typing_wire[] = {8, 42, 16, 1};
    /* openbnet presence::operation(1, 3, 7, None): CLEAR has no value. */
    static const unsigned char clear_wire[] = {
        0x12, 0x26, 0x0a, 0x12,
        0x09, 0, 0, 0, 0, 0, 0, 0, 1,
        0x11, 42, 0, 0, 0, 0, 0, 0, 0,
        0x12, 0x10, 0x0a, 0x0c, 0x0a, 0x0a,
        0x08, 0xce, 0x84, 0x01, 0x10, 1, 0x18, 3, 0x20, 7, 0x10, 1
    };
    unsigned char out[128];
    Bnet__Protocol__Header header = BNET__PROTOCOL__HEADER__INIT;
    Bnet__Protocol__Header *decoded;
    Bnet__Protocol__Connection__ConnectRequest connect = BNET__PROTOCOL__CONNECTION__CONNECT_REQUEST__INIT;
    Bnet__Social__SendOptions options = BNET__SOCIAL__SEND_OPTIONS__INIT;
    Bnet__Social__SendWhisper whisper = BNET__SOCIAL__SEND_WHISPER__INIT;
    Bnet__Social__Typing typing = BNET__SOCIAL__TYPING__INIT;
    Bnet__Social__PresenceNotification *presence;
    Bnet__Social__PresenceOperation *operation;
    header.has_method_id = header.has_size = header.has_service_hash = 1;
    header.method_id = 1;
    header.size = 2;
    header.service_hash = 0x65446991;
    assert(bnet__protocol__header__pack(&header, out) == sizeof(header_wire));
    assert(!memcmp(out, header_wire, sizeof(header_wire)));
    decoded = bnet__protocol__header__unpack(NULL, sizeof(header_wire), header_wire);
    assert(decoded && decoded->service_hash == 0x65446991 && decoded->size == 2);
    bnet__protocol__header__free_unpacked(decoded, NULL);
    assert(!bnet__protocol__header__unpack(NULL, 1, header_wire));
    connect.has_use_bindless_rpc = connect.use_bindless_rpc = 1;
    assert(bnet__protocol__connection__connect_request__pack(&connect, out) == sizeof(connect_wire));
    assert(!memcmp(out, connect_wire, sizeof(connect_wire)));
    options.text = "Hi";
    whisper.has_peer = 1;
    whisper.peer = 42;
    whisper.options = &options;
    assert(bnet__social__send_whisper__pack(&whisper, out) == sizeof(whisper_wire));
    assert(!memcmp(out, whisper_wire, sizeof(whisper_wire)));
    typing.has_peer = typing.has_indicator = 1;
    typing.peer = 42;
    typing.indicator = 1;
    assert(bnet__social__typing__pack(&typing, out) == sizeof(typing_wire));
    assert(!memcmp(out, typing_wire, sizeof(typing_wire)));
    presence = bnet__social__presence_notification__unpack(NULL, sizeof(clear_wire), clear_wire);
    assert(presence && presence->n_state == 1);
    assert(presence->state[0]->entity_id->low == 42);
    assert(presence->state[0]->n_field_operation == 1);
    operation = presence->state[0]->field_operation[0];
    assert(operation->operation == BNET__PROTOCOL__PRESENCE__FIELD_OPERATION__OPERATION_TYPE__CLEAR);
    assert(operation->field->key->field == 3 && operation->field->key->index == 7);
    assert(operation->field->value == NULL);
    assert(bnet__social__presence_notification__pack(presence, out) == sizeof(clear_wire));
    assert(!memcmp(out, clear_wire, sizeof(clear_wire)));
    bnet__social__presence_notification__free_unpacked(presence, NULL);
    puts("Battle.net wire fixtures passed");
    return 0;
}
