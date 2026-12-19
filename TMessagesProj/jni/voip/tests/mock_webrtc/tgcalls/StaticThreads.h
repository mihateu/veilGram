#pragma once

#include "rtc_base/thread.h"

#include <memory>

namespace tgcalls {

class Threads {
public:
    virtual ~Threads() = default;
    virtual webrtc::Thread* getNetworkThread() = 0;
    virtual webrtc::Thread* getMediaThread() = 0;
    virtual webrtc::Thread* getWorkerThread() = 0;
};

class StaticThreads {
public:
    static std::shared_ptr<Threads>& getThreads() {
        static std::shared_ptr<Threads> instance;
        return instance;
    }
};

} // namespace tgcalls
