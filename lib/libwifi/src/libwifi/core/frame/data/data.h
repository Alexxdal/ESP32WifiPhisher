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

#ifndef LIBWIFI_CORE_DATA_H
#define LIBWIFI_CORE_DATA_H

#include <stdint.h>
#include <sys/types.h>

/**
 * Parsed representation of an 802.11 Data frame.
 *
 * transmitter/receiver  - Addr2 / Addr1
 * address3              - Addr3 (usually the BSSID)
 * address4 / has_addr4  - Addr4, present only on 4-address (WDS) frames
 * to_ds / from_ds       - Distribution-system flags from the Frame Control field
 * is_qos / qos_control  - set for QoS Data frames (raw 2-byte QoS Control field)
 * sequence_number       - 12-bit sequence number
 * fragment_number       - 4-bit fragment number
 * has_snap / ethertype  - set when the payload begins with an LLC/SNAP header;
 *                         ethertype is in host byte order
 * body / body_len       - the frame payload (after Addr4 when present)
 */
struct libwifi_data {
    unsigned char transmitter[6];
    unsigned char receiver[6];
    unsigned char *body;
    size_t body_len;
    unsigned char address3[6];
    unsigned char address4[6];
    uint8_t has_addr4;
    uint8_t to_ds;
    uint8_t from_ds;
    uint8_t is_qos;
    uint16_t qos_control;
    uint16_t sequence_number;
    uint8_t fragment_number;
    uint8_t has_snap;
    uint16_t ethertype;
};

#endif /* LIBWIFI_CORE_DATA_H */
