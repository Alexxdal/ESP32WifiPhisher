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

#include "block_ack.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * Block Ack Request: Header(4) | RA(6) | TA(6) | BAR Control(2) | BAR Information(2)
 */
int libwifi_parse_block_ack_request(struct libwifi_block_ack_request *bar, struct libwifi_frame *frame) {
    memset(bar, 0, sizeof(*bar));

    if (frame->frame_control.type != TYPE_CONTROL ||
        frame->frame_control.subtype != SUBTYPE_BLOCK_ACK_REQ) {
        return -EINVAL;
    }

    int needed = (int) sizeof(struct libwifi_ctrl_frame_header) + 16;
    if ((int) frame->len < needed) {
        return -EINVAL;
    }

    memcpy(&bar->frame_header, &frame->header.ctrl, sizeof(struct libwifi_ctrl_frame_header));

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(bar->receiver_addr, body, 6);
    memcpy(bar->transmitter_addr, body + 6, 6);
    memcpy(&bar->bar_control, body + 12, sizeof(uint16_t));
    memcpy(&bar->bar_information, body + 14, sizeof(uint16_t));

    return 0;
}

/**
 * Block Ack: Header(4) | RA(6) | TA(6) | BA Control(2) | BA Information(variable)
 */
int libwifi_parse_block_ack(struct libwifi_block_ack *ba, struct libwifi_frame *frame) {
    memset(ba, 0, sizeof(*ba));

    if (frame->frame_control.type != TYPE_CONTROL ||
        frame->frame_control.subtype != SUBTYPE_BLOCK_ACK) {
        return -EINVAL;
    }

    int needed = (int) sizeof(struct libwifi_ctrl_frame_header) + 14; /* RA + TA + BA Control, BA Information may be empty */
    if ((int) frame->len < needed) {
        return -EINVAL;
    }

    memcpy(&ba->frame_header, &frame->header.ctrl, sizeof(struct libwifi_ctrl_frame_header));

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(ba->receiver_addr, body, 6);
    memcpy(ba->transmitter_addr, body + 6, 6);
    memcpy(&ba->ba_control, body + 12, sizeof(uint16_t));

    int info_len = (int) frame->len - needed;
    if (info_len > 0) {
        ba->ba_information = malloc((size_t) info_len);
        if (ba->ba_information == NULL) {
            return -ENOMEM;
        }
        memcpy(ba->ba_information, body + 14, (size_t) info_len);
        ba->ba_information_len = (size_t) info_len;
    }

    return 0;
}

void libwifi_free_block_ack(struct libwifi_block_ack *ba) {
    if (ba && ba->ba_information) {
        free(ba->ba_information);
        ba->ba_information = NULL;
    }
}
