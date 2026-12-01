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

#include "cts.h"

#include <errno.h>
#include <string.h>

/**
 * CTS: Header(4) | Receiver Addr(6)
 */
int libwifi_parse_cts(struct libwifi_cts *cts, struct libwifi_frame *frame) {
    memset(cts, 0, sizeof(*cts));

    if (frame->frame_control.type != TYPE_CONTROL ||
        frame->frame_control.subtype != SUBTYPE_CTS) {
        return -EINVAL;
    }

    int needed = (int) sizeof(struct libwifi_ctrl_frame_header) + 6;
    if ((int) frame->len < needed) {
        return -EINVAL;
    }

    memcpy(&cts->frame_header, &frame->header.ctrl, sizeof(struct libwifi_ctrl_frame_header));

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(cts->receiver_addr, body, 6);

    return 0;
}
