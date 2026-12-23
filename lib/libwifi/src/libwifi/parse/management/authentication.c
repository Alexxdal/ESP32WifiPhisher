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

#include "authentication.h"
#include "common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * Authentication frames can originate from the BSS or the STA. As with
 * deauthentication, they are parsed into a dedicated struct instead of a
 * libwifi_bss or libwifi_sta.
 *
 * +---------------------------------------------+
 * |        Header (Ordered or Unordered)        |  -- Authentication Header
 * +---------------------------------------------+
 * |               Fixed Parameters              |  -- algorithm, transaction, status
 * +---------------------------------------------+
 * |              Tagged  Parameters             |  -- Variable (challenge text, RSN, ...)
 * +---------------------------------------------+
 */
int libwifi_parse_auth(struct libwifi_parsed_auth *auth, struct libwifi_frame *frame) {
    memset(auth, 0, sizeof(*auth));

    if (frame->frame_control.type != TYPE_MANAGEMENT ||
        frame->frame_control.subtype != SUBTYPE_AUTH) {
        return -EINVAL;
    }

    auth->ordered = frame->frame_control.flags.ordered;

    int hdr_len = auth->ordered
        ? (int) sizeof(struct libwifi_mgmt_ordered_frame_header)
        : (int) sizeof(struct libwifi_mgmt_unordered_frame_header);

    int min_len = hdr_len + (int) sizeof(struct libwifi_auth_fixed_parameters);
    if ((int) frame->len < min_len) {
        return -EINVAL;
    }

    int tags_len = (int) frame->len - hdr_len - (int) sizeof(struct libwifi_auth_fixed_parameters);
    if (tags_len < 0) {
        return -EINVAL;
    }

    if (auth->ordered) {
        memcpy(&auth->frame_header.ordered, &frame->header.mgmt_ordered,
               sizeof(struct libwifi_mgmt_ordered_frame_header));
    } else {
        memcpy(&auth->frame_header.unordered, &frame->header.mgmt_unordered,
               sizeof(struct libwifi_mgmt_unordered_frame_header));
    }

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(&auth->fixed_parameters, body, sizeof(struct libwifi_auth_fixed_parameters));
    body += sizeof(struct libwifi_auth_fixed_parameters);

    if (tags_len > 0) {
        auth->tags.parameters = malloc((size_t) tags_len);
        if (auth->tags.parameters == NULL) {
            return -ENOMEM;
        }
        memcpy(auth->tags.parameters, body, (size_t) tags_len);
        auth->tags.length = (size_t) tags_len;
    }

    return 0;
}

void libwifi_free_parsed_auth(struct libwifi_parsed_auth *auth) {
    if (auth && auth->tags.parameters) {
        free(auth->tags.parameters);
        auth->tags.parameters = NULL;
    }
}
