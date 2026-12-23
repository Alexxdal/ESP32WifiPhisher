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

#include "ps_poll.h"

#include <errno.h>
#include <string.h>

/**
 * PS-Poll: Header(4, Duration field = AID) | BSSID/Addr1(6) | Transmitter/Addr2(6)
 */
int libwifi_parse_ps_poll(struct libwifi_ps_poll *ps_poll, struct libwifi_frame *frame) {
    memset(ps_poll, 0, sizeof(*ps_poll));

    if (frame->frame_control.type != TYPE_CONTROL ||
        frame->frame_control.subtype != SUBTYPE_PS_POLL) {
        return -EINVAL;
    }

    int needed = (int) sizeof(struct libwifi_ctrl_frame_header) + 12;
    if ((int) frame->len < needed) {
        return -EINVAL;
    }

    memcpy(&ps_poll->frame_header, &frame->header.ctrl, sizeof(struct libwifi_ctrl_frame_header));
    /* In a PS-Poll frame the Duration/ID field carries the Association ID */
    ps_poll->aid = frame->header.ctrl.duration;

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(ps_poll->bssid, body, 6);
    memcpy(ps_poll->transmitter_addr, body + 6, 6);

    return 0;
}
