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

#ifndef LIBWIFI_CORE_PS_POLL_H
#define LIBWIFI_CORE_PS_POLL_H

#include <stdint.h>
#include "../frame.h"

/**
 *            PS-Poll Layout
 *  ───────────────────────────────────
 *  ┌─────────────────────────────────┐
 *  │              Header             │  Bytes: 4 (the Duration field carries the AID)
 *  ├─────────────────────────────────┤
 *  │          BSSID (Addr 1)         │  Bytes: 6
 *  ├─────────────────────────────────┤
 *  │    Transmitter Addr (Addr 2)    │  Bytes: 6
 *  └─────────────────────────────────┘
 */
struct libwifi_ps_poll {
    struct libwifi_ctrl_frame_header frame_header;
    uint16_t aid;
    unsigned char bssid[6];
    unsigned char transmitter_addr[6];
};

#endif /* LIBWIFI_CORE_PS_POLL_H */
