/* Copyright 2021 The libwifi Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef LIBWIFI_CORE_BLOCK_ACK_H
#define LIBWIFI_CORE_BLOCK_ACK_H

#include <stdint.h>
#include <stdlib.h>
#include "../frame.h"

/**
 *      Block Ack Request (BAR) Layout
 *  ───────────────────────────────────
 *  Header(4) | RA(6) | TA(6) | BAR Control(2) | BAR Information(2)
 */
struct libwifi_block_ack_request {
    struct libwifi_ctrl_frame_header frame_header;
    unsigned char receiver_addr[6];
    unsigned char transmitter_addr[6];
    uint16_t bar_control;
    uint16_t bar_information;
};

/**
 *          Block Ack (BA) Layout
 *  ───────────────────────────────────
 *  Header(4) | RA(6) | TA(6) | BA Control(2) | BA Information(variable)
 *
 * The BA Information field is variable (Block Ack Starting Sequence Control
 * plus a bitmap whose size depends on the BA type), so it is kept in a
 * dynamically allocated buffer that must be freed with libwifi_free_block_ack.
 */
struct libwifi_block_ack {
    struct libwifi_ctrl_frame_header frame_header;
    unsigned char receiver_addr[6];
    unsigned char transmitter_addr[6];
    uint16_t ba_control;
    unsigned char *ba_information;
    size_t ba_information_len;
};

#endif /* LIBWIFI_CORE_BLOCK_ACK_H */
