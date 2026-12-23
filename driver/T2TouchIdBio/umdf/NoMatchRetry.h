// SPDX-License-Identifier: GPL-2.0-only
#pragma once

namespace t2::capture {
// One instance per WBF request. Has no authority to accept a fingerprint.
// A delay is only a scheduling aid, never proof of finger lift or freshness.
class NoMatchRetry final {
public:
    enum class Action { Retry, ReturnNoMatch, Cancel, Fail };
    enum class Wait { Elapsed, Interrupted, Failed };
    static constexpr unsigned delayMs = 600;

    template<class WaitFn>
    Action AfterNoMatch(WaitFn wait) {
        if (used_) return Action::ReturnNoMatch;
        used_ = true;
        switch (wait(delayMs)) {
        case Wait::Elapsed: return Action::Retry;
        case Wait::Interrupted: return Action::Cancel;
        default: return Action::Fail;
        }
    }
private:
    bool used_ = false;
};
}
