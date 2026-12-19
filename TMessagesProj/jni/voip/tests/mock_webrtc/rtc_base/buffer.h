#pragma once

#include <cstdint>
#include <cstring>
#include <vector>

namespace webrtc {

class Buffer {
public:
    Buffer() = default;
    Buffer(const void* data, size_t size) {
        SetData(data, size);
    }

    const uint8_t* data() const {
        return data_.empty() ? nullptr : data_.data();
    }

    uint8_t* data() {
        return data_.empty() ? nullptr : data_.data();
    }

    size_t size() const {
        return data_.size();
    }

    bool empty() const {
        return data_.empty();
    }

    void Clear() {
        data_.clear();
    }

    void SetData(const void* data, size_t size) {
        if (size == 0 || data == nullptr) {
            data_.clear();
            return;
        }
        const auto* bytes = static_cast<const uint8_t*>(data);
        data_.assign(bytes, bytes + size);
    }

private:
    std::vector<uint8_t> data_;
};

class TimeDelta {
public:
    static constexpr TimeDelta Seconds(int64_t seconds) {
        return TimeDelta(seconds * 1000000);
    }
    static constexpr TimeDelta Millis(int64_t ms) {
        return TimeDelta(ms * 1000);
    }
    constexpr int64_t ms() const {
        return us_ / 1000;
    }
    constexpr int64_t us() const {
        return us_;
    }

private:
    explicit constexpr TimeDelta(int64_t us) : us_(us) {}
    int64_t us_ = 0;
};

class Timestamp {
public:
    static constexpr Timestamp Micros(int64_t us) {
        return Timestamp(us);
    }
    constexpr int64_t us() const {
        return us_;
    }
    bool operator==(const Timestamp& other) const {
        return us_ == other.us_;
    }

private:
    explicit constexpr Timestamp(int64_t us) : us_(us) {}
    int64_t us_ = 0;
};

} // namespace webrtc
