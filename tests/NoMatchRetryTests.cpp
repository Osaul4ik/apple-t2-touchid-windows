// SPDX-License-Identifier: GPL-2.0-only
#include "../driver/T2TouchIdBio/umdf/NoMatchRetry.h"
#include <cstdio>
using Policy = t2::capture::NoMatchRetry;
using Action = Policy::Action;
using Wait = Policy::Wait;
int main() {
    unsigned waits = 0;
    unsigned millis = 0;
    auto elapsed = [&](unsigned ms) { ++waits; millis += ms; return Wait::Elapsed; };
    Policy request;
    if (request.AfterNoMatch(elapsed) != Action::Retry || millis != 600) return 1;
    for (int i = 0; i < 1000; ++i)
        if (request.AfterNoMatch(elapsed) != Action::ReturnNoMatch) return 2;
    if (waits != 1) return 3;
    Policy cancelled, failed, next;
    if (cancelled.AfterNoMatch([](unsigned){ return Wait::Interrupted; }) != Action::Cancel) return 4;
    if (failed.AfterNoMatch([](unsigned){ return Wait::Failed; }) != Action::Fail) return 5;
    if (next.AfterNoMatch(elapsed) != Action::Retry || waits != 2) return 6;
    if (cancelled.AfterNoMatch(elapsed) != Action::ReturnNoMatch) return 7;
    if (failed.AfterNoMatch(elapsed) != Action::ReturnNoMatch || waits != 2) return 8;
    std::puts("PASS: delay, retry cap, interrupt, wait failure, fresh request, terminal states");
}
