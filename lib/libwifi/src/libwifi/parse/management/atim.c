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

#include "atim.h"

#include <errno.h>
#include <string.h>

/**
 * An ATIM frame consists of a management header only, with no body.
 *
 * +---------------------------------------------+
 * |        Header (Ordered or Unordered)        |  -- ATIM Header
 * +---------------------------------------------+
 */
int libwifi_parse_atim(struct libwifi_parsed_atim *atim, struct libwifi_frame *frame) {
    memset(atim, 0, sizeof(*atim));

    if (frame->frame_control.type != TYPE_MANAGEMENT ||
        frame->frame_control.subtype != SUBTYPE_ATIM) {
        return -EINVAL;
    }

    atim->ordered = frame->frame_control.flags.ordered;

    int hdr_len = atim->ordered
        ? (int) sizeof(struct libwifi_mgmt_ordered_frame_header)
        : (int) sizeof(struct libwifi_mgmt_unordered_frame_header);

    if ((int) frame->len < hdr_len) {
        return -EINVAL;
    }

    if (atim->ordered) {
        memcpy(&atim->frame_header.ordered, &frame->header.mgmt_ordered,
               sizeof(struct libwifi_mgmt_ordered_frame_header));
    } else {
        memcpy(&atim->frame_header.unordered, &frame->header.mgmt_unordered,
               sizeof(struct libwifi_mgmt_unordered_frame_header));
    }

    return 0;
}
