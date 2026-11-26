// SPDX-License-Identifier: Apache-2.0
#include "pad_gesture.h"

#include <algorithm>
#include <cmath>

namespace pocketpad {

float Gesture::toDisplayX(int x) const {
    return static_cast<float>(x) * geo_.displayWidth / geo_.padWidth;
}

float Gesture::toDisplayY(int y) const {
    return static_cast<float>(y) * geo_.displayHeight / geo_.padHeight;
}

bool Gesture::pastThreshold(int x, int y) const {
    float cx = toDisplayX(x);
    bool middle = cx >= kBandLeft && cx <= kBandRight;
    float slopX = middle ? kMiddleSlopX : kEdgeSlopX;
    float slopY = middle ? kMiddleSlopY : kEdgeSlopY;
    // Stock sends nothing while both distances are within the slop.
    return std::fabs(cx - toDisplayX(downX_)) > slopX ||
           std::fabs(toDisplayY(y) - toDisplayY(downY_)) > slopY;
}

std::vector<Output> Gesture::onFrame(bool touching, int x, int y) {
    std::vector<Output> out;
    x = std::clamp(x, 0, geo_.padWidth);
    y = std::clamp(y, 0, geo_.padHeight);
    if (!touching) {
        if (state_ == DRAGGING) out.push_back({Output::UP, lastX_, lastY_});
        state_ = IDLE;
        return out;
    }
    switch (state_) {
        case IDLE:
            state_ = HELD;
            downX_ = lastX_ = x;
            downY_ = lastY_ = y;
            break;
        case HELD:
            if (!pastThreshold(x, y)) {
                lastX_ = x;
                lastY_ = y;
                break;
            }
            state_ = DRAGGING;
            out.push_back({Output::DOWN, lastX_, lastY_});
            out.push_back({Output::MOVE, x, y});
            lastX_ = x;
            lastY_ = y;
            break;
        case DRAGGING:
            if (x != lastX_ || y != lastY_) out.push_back({Output::MOVE, x, y});
            lastX_ = x;
            lastY_ = y;
            break;
    }
    return out;
}

std::vector<Output> Gesture::cancel() {
    std::vector<Output> out;
    if (state_ == DRAGGING) out.push_back({Output::UP, lastX_, lastY_});
    state_ = IDLE;
    return out;
}

Mode parseMode(const std::string& value) {
    if (value == "1") return Mode::SCROLL;
    if (value == "2") return Mode::CURSOR;
    return Mode::NONE;
}

void encodeRecord(int32_t type, int32_t x, int32_t y, uint8_t out[kRecordBytes]) {
    const int32_t values[3] = {type, x, y};
    for (int i = 0; i < 3; i++) {
        uint32_t v = static_cast<uint32_t>(values[i]);
        for (int b = 0; b < 4; b++) out[i * 4 + b] = static_cast<uint8_t>(v >> (8 * b));
    }
}

int32_t recordType(Output::Type type) {
    switch (type) {
        case Output::DOWN: return REC_DOWN;
        case Output::MOVE: return REC_MOVE;
        case Output::UP: return REC_UP;
    }
    return REC_UP;
}

int packageAppId(const std::string& packagesList, const std::string& name) {
    size_t pos = 0;
    while (pos < packagesList.size()) {
        size_t end = packagesList.find('\n', pos);
        if (end == std::string::npos) end = packagesList.size();
        std::string line = packagesList.substr(pos, end - pos);
        pos = end + 1;
        if (line.compare(0, name.size() + 1, name + " ") != 0) continue;
        size_t start = name.size() + 1;
        size_t stop = line.find(' ', start);
        std::string uid = line.substr(start, stop == std::string::npos ? std::string::npos : stop - start);
        if (uid.empty() || uid.size() > 9 || uid.find_first_not_of("0123456789") != std::string::npos) return -1;
        return std::stoi(uid) % 100000;
    }
    return -1;
}

}  // namespace pocketpad
