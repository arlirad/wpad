#include "handshake.hpp"

#include "aes.hpp"
#include "eapol.hpp"
#include "wpa2.hpp"

namespace astia::wifi {
    namespace {
        bool same_bytes(const u8* left, const u8* right, usz count) {
            for (usz index = 0; index < count; ++index) {
                if (left[index] != right[index])
                    return false;
            }

            return true;
        }

        void copy_bytes(u8* destination, const u8* source, usz count) {
            for (usz index = 0; index < count; ++index) {
                destination[index] = source[index];
            }
        }

        /// Check an EAPOL-Key frame's MIC with `kck`; `copy` is scratch.
        bool mic_valid(const u8 kck[eapol_mic_bytes], span<const u8> frame, u8* copy) {
            if (frame.size() > eapol_frame_max)
                return false;

            copy_bytes(copy, frame.data(), frame.size());

            for (usz index = 0; index < eapol_mic_bytes; ++index) {
                copy[eapol_mic_offset + index] = 0;
            }

            u8 digest[sha1_bytes];

            hmac_sha1(span<const u8>(kck, eapol_mic_bytes),
                      span<const u8>(copy, frame.size()), digest);

            return same_bytes(digest, frame.data() + eapol_mic_offset, eapol_mic_bytes);
        }

        /// Big-endian replay counter comparison.
        bool replay_before(const u8* candidate, const u8* stored) {
            for (usz index = 0; index < 8; ++index) {
                if (candidate[index] != stored[index])
                    return candidate[index] < stored[index];
            }

            return false;
        }
    } // namespace

    void handshake::begin(const u8 pmk[32], span<const u8> sta, span<const u8> bssid,
                          const u8 snonce[snonce_bytes]) {
        copy_bytes(_pmk, pmk, sizeof _pmk);
        copy_bytes(_sta, sta.data(), 6);
        copy_bytes(_bssid, bssid.data(), 6);
        copy_bytes(_snonce, snonce, sizeof _snonce);

        _gtk_length = 0;
        _step       = handshake_step::idle;
    }

    usz handshake::receive(span<const u8> frame, u8* reply, usz capacity) {
        eapol_key key;

        if (!parse_eapol_key(frame, key))
            return 0;

        if ((key.key_info & key_info_pairwise) == 0)
            return 0;

        const bool ack = (key.key_info & key_info_ack) != 0;
        const bool mic = (key.key_info & key_info_mic) != 0;

        if (ack && !mic) {
            // Message 1 (or its retransmission): the AP nonce derives the
            // pairwise key.
            copy_bytes(_anonce, key.nonce, sizeof _anonce);

            _has_anonce = true;

            if (!derive_ptk(_pmk, span<const u8>(key.nonce, sizeof key.nonce),
                            span<const u8>(_snonce, sizeof _snonce),
                            span<const u8>(_bssid, 6), span<const u8>(_sta, 6), _ptk)) {
                _step = handshake_step::failed;

                return 0;
            }

            copy_bytes(_replay, key.replay, sizeof _replay);

            eapol_key response;

            response.key_info   = static_cast<u16>((key.key_info & key_info_version) |
                                                   key_info_pairwise | key_info_mic);
            response.key_length = key.key_length;

            copy_bytes(response.replay, _replay, sizeof _replay);
            copy_bytes(response.nonce, _snonce, sizeof _snonce);

            const usz length =
                build_eapol_key(response, span<const u8>(), reply, capacity);
            if (length == 0) {
                _step = handshake_step::failed;

                return 0;
            }

            eapol_mic(_ptk + kck_offset, reply, length);

            _step = handshake_step::message_2_ready;

            return length;
        }

        if (ack && mic) {
            // Message 3: it must follow message 1, use its nonce and not
            // replay an older counter.
            if (!_has_anonce || !same_bytes(key.nonce, _anonce, sizeof _anonce) ||
                replay_before(key.replay, _replay)) {
                _step = handshake_step::failed;

                return 0;
            }

            // Verify the MIC, unwrap the key data and install.
            u8 copy[eapol_frame_max];

            if (frame.size() > sizeof copy) {
                _step = handshake_step::failed;

                return 0;
            }

            copy_bytes(copy, frame.data(), frame.size());

            for (usz index = 0; index < eapol_mic_bytes; ++index) {
                copy[eapol_mic_offset + index] = 0;
            }

            u8 digest[sha1_bytes];

            hmac_sha1(span<const u8>(_ptk + kck_offset, eapol_mic_bytes),
                      span<const u8>(copy, frame.size()), digest);

            if (!same_bytes(digest, frame.data() + eapol_mic_offset, eapol_mic_bytes)) {
                _step = handshake_step::failed;

                return 0;
            }

            copy_bytes(_replay, key.replay, sizeof _replay);

            u8 unwrapped[eapol_frame_max];

            span<const u8> data = key.data;

            if ((key.key_info & key_info_encrypted) != 0) {
                const usz length =
                    aes_unwrap(_ptk + kek_offset, key.data, unwrapped, sizeof unwrapped);
                if (length == 0) {
                    _step = handshake_step::failed;

                    return 0;
                }

                data = span<const u8>(unwrapped, length);
            }

            _gtk_length = 0;

            usz at = 0;

            while (at + 2 <= data.size()) {
                const u8  type   = data[at];
                const usz length = data[at + 1];

                if (at + 2 + length > data.size())
                    break;

                if (type == 0xdd && length >= 6 && data[at + 2] == 0x00 &&
                    data[at + 3] == 0x0f && data[at + 4] == 0xac &&
                    data[at + 5] == 0x01) {
                    const usz key_length = length - 6;
                    if (key_length <= gtk_max_bytes) {
                        copy_bytes(_gtk, data.data() + at + 8, key_length);

                        _gtk_length = key_length;
                    }
                }

                at += 2 + length;
            }

            eapol_key response;

            response.key_info =
                static_cast<u16>((key.key_info & key_info_version) | key_info_pairwise |
                                 key_info_mic | key_info_secure);

            copy_bytes(response.replay, _replay, sizeof _replay);

            const usz length =
                build_eapol_key(response, span<const u8>(), reply, capacity);
            if (length == 0) {
                _step = handshake_step::failed;

                return 0;
            }

            eapol_mic(_ptk + kck_offset, reply, length);

            _step = handshake_step::complete;

            return length;
        }

        _step = handshake_step::failed;

        return 0;
    }

    void handshake_ap::begin(const u8 pmk[32], span<const u8> sta, span<const u8> bssid,
                             const u8 anonce[snonce_bytes], span<const u8> gtk) {
        copy_bytes(_pmk, pmk, sizeof _pmk);
        copy_bytes(_sta, sta.data(), 6);
        copy_bytes(_bssid, bssid.data(), 6);
        copy_bytes(_anonce, anonce, sizeof _anonce);

        _gtk_length = gtk.size() < sizeof _gtk ? gtk.size() : sizeof _gtk;

        for (usz index = 0; index < _gtk_length; ++index) {
            _gtk[index] = gtk[index];
        }

        for (usz index = 0; index < sizeof _replay; ++index) {
            _replay[index] = 0;
        }

        _step = handshake_ap_step::idle;
    }

    usz handshake_ap::message_1(u8* reply, usz capacity) {
        eapol_key message;

        message.key_info   = 2 | key_info_pairwise | key_info_ack;
        message.key_length = 16;
        _replay[7]         = 1;

        copy_bytes(message.replay, _replay, sizeof _replay);
        copy_bytes(message.nonce, _anonce, sizeof _anonce);

        const usz length = build_eapol_key(message, span<const u8>(), reply, capacity);

        _step =
            length != 0 ? handshake_ap_step::message_1_sent : handshake_ap_step::failed;

        return length;
    }

    usz handshake_ap::receive(span<const u8> frame, u8* reply, usz capacity) {
        eapol_key key;

        if (!parse_eapol_key(frame, key) || (key.key_info & key_info_pairwise) == 0) {
            _step = handshake_ap_step::failed;

            return 0;
        }

        const bool ack = (key.key_info & key_info_ack) != 0;
        const bool mic = (key.key_info & key_info_mic) != 0;

        if (ack || !mic) {
            _step = handshake_ap_step::failed;

            return 0;
        }

        if (_step == handshake_ap_step::message_1_sent) {
            // Message 2: derive the PTK from both nonces and check its MIC.
            if (!derive_ptk(_pmk, span<const u8>(_anonce, sizeof _anonce),
                            span<const u8>(key.nonce, sizeof key.nonce),
                            span<const u8>(_bssid, 6), span<const u8>(_sta, 6), _ptk)) {
                _step = handshake_ap_step::failed;

                return 0;
            }

            u8 copy[eapol_frame_max];

            if (!mic_valid(_ptk + kck_offset, frame, copy)) {
                _step = handshake_ap_step::failed;

                return 0;
            }

            // Message 3: our nonce, the wrapped GTK and a MIC.
            u8 kde[8 + gtk_max_bytes];

            kde[0] = 0xdd;
            kde[1] = static_cast<u8>(6 + _gtk_length);
            kde[2] = 0x00;
            kde[3] = 0x0f;
            kde[4] = 0xac;
            kde[5] = 0x01;
            kde[6] = 0x01;
            kde[7] = 0x00;

            for (usz index = 0; index < _gtk_length; ++index) {
                kde[8 + index] = _gtk[index];
            }

            u8 wrapped[64];

            const usz kde_length = 8 + _gtk_length;
            const usz wrapped_length =
                aes_wrap(_ptk + kek_offset, span<const u8>(kde, kde_length), wrapped,
                         sizeof wrapped);

            if (wrapped_length == 0) {
                _step = handshake_ap_step::failed;

                return 0;
            }

            _replay[7] = static_cast<u8>(_replay[7] + 1);

            eapol_key message;

            message.key_info = static_cast<u16>(
                (key.key_info & key_info_version) | key_info_pairwise | key_info_ack |
                key_info_mic | key_info_install | key_info_secure | key_info_encrypted);
            message.key_length = 16;

            copy_bytes(message.replay, _replay, sizeof _replay);
            copy_bytes(message.nonce, _anonce, sizeof _anonce);

            const usz length = build_eapol_key(
                message, span<const u8>(wrapped, wrapped_length), reply, capacity);
            if (length == 0) {
                _step = handshake_ap_step::failed;

                return 0;
            }

            eapol_mic(_ptk + kck_offset, reply, length);

            _step = handshake_ap_step::message_3_sent;

            return length;
        }

        // Message 4 acknowledges message 3.
        u8 copy[eapol_frame_max];

        if (!mic_valid(_ptk + kck_offset, frame, copy)) {
            _step = handshake_ap_step::failed;

            return 0;
        }

        _step = handshake_ap_step::complete;

        return 0;
    }
} // namespace astia::wifi
