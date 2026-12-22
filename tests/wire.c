/* SPDX-License-Identifier: GPL-3.0-or-later */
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
    unsigned char out[128];
    Bnet__Protocol__Header header = BNET__PROTOCOL__HEADER__INIT;
    Bnet__Protocol__Header *decoded;
    Bnet__Protocol__Connection__ConnectRequest connect = BNET__PROTOCOL__CONNECTION__CONNECT_REQUEST__INIT;
    Bnet__Social__SendOptions options = BNET__SOCIAL__SEND_OPTIONS__INIT;
    Bnet__Social__SendWhisper whisper = BNET__SOCIAL__SEND_WHISPER__INIT;
    Bnet__Social__Typing typing = BNET__SOCIAL__TYPING__INIT;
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
    puts("Battle.net wire fixtures passed");
    return 0;
}
