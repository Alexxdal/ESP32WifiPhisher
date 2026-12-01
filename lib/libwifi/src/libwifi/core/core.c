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

#include "core.h"
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

/**
 * Random MAC addresses, achieved by obtaining 6 bytes of /dev/urandom via getrandom()
 */
/*
 * Weak, non-cryptographic fallback used only if getrandom() fails (very rare).
 * Better than leaving the address at a constant value; not used on the happy path.
 */
static void libwifi_fill_weak_random(unsigned char *buf, size_t len) {
    static int seeded = 0;
    if (!seeded) {
        srand((unsigned int) time(NULL));
        seeded = 1;
    }
    for (size_t i = 0; i < len; i++) {
        buf[i] = (unsigned char) (rand() & 0xff);
    }
}

void libwifi_random_mac(unsigned char buf[6], unsigned char prefix[3]) {
    memset(buf, 0, 6);
    if (prefix != NULL) {
        memcpy(buf, prefix, 3);
#if __APPLE__
        arc4random_buf(buf + 3, 3);
#else
        if (getrandom(buf + 3, 3, 0) != 3) {
            libwifi_fill_weak_random(buf + 3, 3);
        }
#endif /* __APPLE__ */
    } else {
#if __APPLE__
        arc4random_buf(buf, 6);
#else
        if (getrandom(buf, 6, 0) != 6) {
            libwifi_fill_weak_random(buf, 6);
        }
#endif /* __APPLE__ */
    }
}

/**
 * Dummy linker test function
 */
void libwifi_dummy(void) {
    return;
}

/**
 * Version
 */
const char *libwifi_get_version(void) {
    return LIBWIFI_VERSION;
}
