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

#include "timing_ad.h"
#include "common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * Timing Advertisement frames (management subtype 6) carry a fixed-parameter
 * block followed by tagged parameters (notably the Time Advertisement element).
 *
 * +---------------------------------------------+
 * |        Header (Ordered or Unordered)        |  -- Timing Advertisement Header
 * +---------------------------------------------+
 * |               Fixed Parameters              |  -- timestamp, intervals, power, ...
 * +---------------------------------------------+
 * |              Tagged  Parameters             |  -- Variable
 * +---------------------------------------------+
 */
int libwifi_parse_timing_advert(struct libwifi_parsed_timing_advert *advert, struct libwifi_frame *frame) {
    memset(advert, 0, sizeof(*advert));

    if (frame->frame_control.type != TYPE_MANAGEMENT ||
        frame->frame_control.subtype != SUBTYPE_TIME_ADV) {
        return -EINVAL;
    }

    advert->ordered = frame->frame_control.flags.ordered;

    int hdr_len = advert->ordered
        ? (int) sizeof(struct libwifi_mgmt_ordered_frame_header)
        : (int) sizeof(struct libwifi_mgmt_unordered_frame_header);

    int min_len = hdr_len + (int) sizeof(struct libwifi_timing_advert_fixed_params);
    if ((int) frame->len < min_len) {
        return -EINVAL;
    }

    int tags_len = (int) frame->len - hdr_len - (int) sizeof(struct libwifi_timing_advert_fixed_params);
    if (tags_len < 0) {
        return -EINVAL;
    }

    if (advert->ordered) {
        memcpy(&advert->frame_header.ordered, &frame->header.mgmt_ordered,
               sizeof(struct libwifi_mgmt_ordered_frame_header));
    } else {
        memcpy(&advert->frame_header.unordered, &frame->header.mgmt_unordered,
               sizeof(struct libwifi_mgmt_unordered_frame_header));
    }

    const unsigned char *body = (const unsigned char *) frame->body;
    if (body == NULL) {
        return -EINVAL;
    }

    memcpy(&advert->fixed_parameters, body, sizeof(struct libwifi_timing_advert_fixed_params));
    body += sizeof(struct libwifi_timing_advert_fixed_params);

    if (tags_len > 0) {
        advert->tags.parameters = malloc((size_t) tags_len);
        if (advert->tags.parameters == NULL) {
            return -ENOMEM;
        }
        memcpy(advert->tags.parameters, body, (size_t) tags_len);
        advert->tags.length = (size_t) tags_len;
    }

    return 0;
}

void libwifi_free_parsed_timing_advert(struct libwifi_parsed_timing_advert *advert) {
    if (advert && advert->tags.parameters) {
        free(advert->tags.parameters);
        advert->tags.parameters = NULL;
    }
}
