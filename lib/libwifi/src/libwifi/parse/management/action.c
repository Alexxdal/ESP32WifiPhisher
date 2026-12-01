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

#include "action.h"
#include "common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * Action (and Action No Ack) frames carry a 1-byte Category code followed by a
 * variable, category-specific body. The body is kept here as an opaque buffer
 * in tags, mirroring the generator which also treats it as an opaque detail
 * blob. This avoids the 255-byte limit of the uint8_t detail_length field used
 * on the generation side.
 *
 * +---------------------------------------------+
 * |        Header (Ordered or Unordered)        |  -- Action Header
 * +---------------------------------------------+
 * |                   Category                  |  -- 1 byte
 * +---------------------------------------------+
 * |              Category-specific body         |  -- Variable (stored in tags)
 * +---------------------------------------------+
 */
int libwifi_parse_action(struct libwifi_parsed_action *action, struct libwifi_frame *frame) {
    memset(action, 0, sizeof(*action));

    if (frame->frame_control.type != TYPE_MANAGEMENT ||
        (frame->frame_control.subtype != SUBTYPE_ACTION &&
         frame->frame_control.subtype != SUBTYPE_ACTION_NOACK)) {
        return -EINVAL;
    }

    action->ordered = frame->frame_control.flags.ordered;

    int hdr_len = action->ordered
        ? (int) sizeof(struct libwifi_mgmt_ordered_frame_header)
        : (int) sizeof(struct libwifi_mgmt_unordered_frame_header);

    /* An action frame carries at least a 1-byte category code */
    int min_len = hdr_len + (int) sizeof(uint8_t);
    if ((int) frame->len < min_len) {
        return -EINVAL;
    }

    int detail_len = (int) frame->len - hdr_len - (int) sizeof(uint8_t);
    if (detail_len < 0) {
        return -EINVAL;
    }

    if (action->ordered) {
        memcpy(&action->frame_header.ordered, &frame->header.mgmt_ordered,
               sizeof(struct libwifi_mgmt_ordered_frame_header));
    } else {
        memcpy(&action->frame_header.unordered, &frame->header.mgmt_unordered,
               sizeof(struct libwifi_mgmt_unordered_frame_header));
    }

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    action->category = body[0];
    body += sizeof(uint8_t);

    if (detail_len > 0) {
        action->tags.parameters = malloc((size_t) detail_len);
        if (action->tags.parameters == NULL) {
            return -ENOMEM;
        }
        memcpy(action->tags.parameters, body, (size_t) detail_len);
        action->tags.length = (size_t) detail_len;
    }

    return 0;
}

void libwifi_free_parsed_action(struct libwifi_parsed_action *action) {
    if (action && action->tags.parameters) {
        free(action->tags.parameters);
        action->tags.parameters = NULL;
    }
}
