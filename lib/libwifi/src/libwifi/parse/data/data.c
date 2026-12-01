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

#include "data.h"
#include "../../core/misc/llc.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * Parse an 802.11 Data frame into a struct libwifi_data. Addresses, sequence
 * information, the optional QoS Control field and (for non-QoS WDS frames)
 * Addr4 are extracted, and an LLC/SNAP header - if present - is recognised so
 * the payload EtherType is exposed.
 */
int libwifi_parse_data(struct libwifi_data *data, struct libwifi_frame *frame) {
    memset(data, 0, sizeof(*data));

    if (frame->frame_control.type != TYPE_DATA) {
        return -EINVAL;
    }

    int is_qos = (frame->flags & LIBWIFI_FLAGS_IS_QOS) ? 1 : 0;
    data->is_qos = (uint8_t) is_qos;

    if (is_qos) {
        memcpy(data->receiver, frame->header.data_qos.addr1, 6);
        memcpy(data->transmitter, frame->header.data_qos.addr2, 6);
        memcpy(data->address3, frame->header.data_qos.addr3, 6);
        data->sequence_number = (uint16_t) frame->header.data_qos.seq_control.sequence_number;
        data->fragment_number = (uint8_t) frame->header.data_qos.seq_control.fragment_number;
        memcpy(&data->qos_control, &frame->header.data_qos.qos_control, sizeof(uint16_t));
    } else {
        memcpy(data->receiver, frame->header.data.addr1, 6);
        memcpy(data->transmitter, frame->header.data.addr2, 6);
        memcpy(data->address3, frame->header.data.addr3, 6);
        data->sequence_number = (uint16_t) frame->header.data.seq_control.sequence_number;
        data->fragment_number = (uint8_t) frame->header.data.seq_control.fragment_number;
    }

    data->to_ds = (uint8_t) frame->frame_control.flags.to_ds;
    data->from_ds = (uint8_t) frame->frame_control.flags.from_ds;

    const unsigned char *payload = (const unsigned char *) frame->body;
    size_t payload_len = (frame->len > frame->header_len) ? (frame->len - frame->header_len) : 0;

    /*
     * 4-address (WDS) frames place Addr4 right after the Sequence Control field.
     * In a QoS frame libwifi_get_wifi_frame already consumes those bytes as the
     * QoS Control field, so Addr4 is only reliably recoverable for non-QoS frames.
     */
    if (data->to_ds && data->from_ds && !is_qos && payload != NULL && payload_len >= 6) {
        memcpy(data->address4, payload, 6);
        data->has_addr4 = 1;
        payload += 6;
        payload_len -= 6;
    }

    /* Recognise an LLC/SNAP header and expose the L3 EtherType (host order). */
    if (payload != NULL && payload_len >= sizeof(struct libwifi_logical_link_ctrl)) {
        const struct libwifi_logical_link_ctrl *llc =
            (const struct libwifi_logical_link_ctrl *) payload;
        if (llc->dsap == 0xAA && llc->ssap == 0xAA && llc->control == 0x03) {
            data->has_snap = 1;
            data->ethertype = (uint16_t) (((uint16_t) payload[6] << 8) | (uint16_t) payload[7]);
        }
    }

    data->body_len = payload_len;
    if (payload_len > 0) {
        data->body = malloc(payload_len);
        if (data->body == NULL) {
            return -ENOMEM;
        }
        memcpy(data->body, payload, payload_len);
    }

    return 0;
}

void libwifi_free_data(struct libwifi_data *data) {
    if (data && data->body) {
        free(data->body);
        data->body = NULL;
    }
}
