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

#include "disassociation.h"
#include "common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * TODO: potentally write a parsed_to_gen function that converts a parsed disassoc back into
 * something that can be passed directly into the interface?
 */

/**
 * Disassociation frames can originate from the BSS or the STA, with no way to know
 * who sent the frame by looking at just the frame alone. Because of this, they are
 * parsed into a struct libwifi_parsed_disassoc instead of a libwifi_bss or libwifi_sta.
 *
 * ┌─────────────────────────────────────────────┐
 * │        Header (Ordered or Unordered)        │  ── Disassociation Header
 * ├─────────────────────────────────────────────┤
 * │               Fixed Parameters              │  ─┐
 * ├─────────────────────────────────────────────┤   ├──  Disassociation Body
 * │              Tagged  Parameters             │  ─┘
 * └─────────────────────────────────────────────┘
 */
int libwifi_parse_disassoc(struct libwifi_parsed_disassoc *disassoc, struct libwifi_frame *frame) {
    memset(disassoc, 0, sizeof(*disassoc));

    if (frame->frame_control.type != TYPE_MANAGEMENT ||
        frame->frame_control.subtype != SUBTYPE_DISASSOC) {
        return -EINVAL;
    }

    disassoc->ordered = frame->frame_control.flags.ordered;

    int hdr_len = disassoc->ordered
        ? (int) sizeof(struct libwifi_mgmt_ordered_frame_header)
        : (int) sizeof(struct libwifi_mgmt_unordered_frame_header);

    int min_len = hdr_len + (int) sizeof(struct libwifi_disassoc_fixed_parameters);
    if ((int) frame->len < min_len) {
        return -EINVAL;
    }

    int tags_len = (int) frame->len - hdr_len - (int) sizeof(struct libwifi_disassoc_fixed_parameters);
    if (tags_len < 0) {
        return -EINVAL;
    }

    if (disassoc->ordered) {
        memcpy(&disassoc->frame_header.ordered, &frame->header.mgmt_ordered,
               sizeof(struct libwifi_mgmt_ordered_frame_header));
    } else {
        memcpy(&disassoc->frame_header.unordered, &frame->header.mgmt_unordered,
               sizeof(struct libwifi_mgmt_unordered_frame_header));
    }

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(&disassoc->fixed_parameters, body, sizeof(struct libwifi_disassoc_fixed_parameters));
    body += sizeof(struct libwifi_disassoc_fixed_parameters);

    if (tags_len > 0) {
        disassoc->tags.parameters = malloc((size_t) tags_len);
        if (disassoc->tags.parameters == NULL) {
            return -ENOMEM;
        }
        memcpy(disassoc->tags.parameters, body, (size_t) tags_len);
        disassoc->tags.length = (size_t) tags_len;
    }

    return 0;
}

void libwifi_free_parsed_disassoc(struct libwifi_parsed_disassoc *disassoc) {
    if (disassoc && disassoc->tags.parameters) {
        free(disassoc->tags.parameters);
        disassoc->tags.parameters = NULL;
    }
}
