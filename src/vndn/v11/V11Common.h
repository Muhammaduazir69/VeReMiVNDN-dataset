//
// VeReMiVNDN v1.1 - shared run-level state
//
// Everything here is new in v1.1 and is reached only when a controller is
// configured for it (channelModel, controlPlane, nodeViewFile, ...). With the
// default parameter values none of it changes the behaviour of older
// configurations.
//
#ifndef __VEREMIVNDN_V11COMMON_H
#define __VEREMIVNDN_V11COMMON_H

#include <omnetpp.h>
#include <cstdio>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include "../../ndn/packets/NdnPackets_m.h"

using namespace omnetpp;

namespace veremivndn {

// ---------------------------------------------------------------------------
// Deterministic per-(index, seed, salt) uniform draw in [0,1). Used to pick
// attackers and roles independently of the order in which vehicles enter.
// ---------------------------------------------------------------------------
inline double v11HashUniform(long index, long seed, long salt) {
    uint64_t z = (uint64_t)index * 0x9E3779B97F4A7C15ULL
               ^ ((uint64_t)seed + 0xBF58476D1CE4E5B9ULL) * 0x94D049BB133111EBULL
               ^ ((uint64_t)salt * 0xD6E8FEB86659FD93ULL);
    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL;
    z ^= z >> 27; z *= 0x94D049BB133111EBULL;
    z ^= z >> 31;
    return (double)(z >> 11) * (1.0 / 9007199254740992.0);
}

// ---------------------------------------------------------------------------
// Frame size and airtime (IEEE 802.11p, 6 Mbit/s, 10 MHz channel).
// ---------------------------------------------------------------------------
inline int v11FrameBytes(cPacket *pkt) {
    const int MAC_PHY = 38;                         // MAC header + FCS + LLC
    if (auto *b = dynamic_cast<BeaconPacket *>(pkt)) {
        (void)b; return MAC_PHY + 62;
    }
    if (auto *a = dynamic_cast<PrefixAnnouncement *>(pkt)) {
        return MAC_PHY + 34 + (int)strlen(a->getPrefixList())
               + (a->isSigned() ? 64 : 0);
    }
    if (auto *d = dynamic_cast<DataPacket *>(pkt)) {
        return MAC_PHY + 24 + (int)strlen(d->getName()) + d->getContentLength()
               + (d->isSigned() ? 64 : 0);
    }
    if (auto *n = dynamic_cast<NackPacket *>(pkt)) {
        return MAC_PHY + 20 + (int)strlen(n->getName());
    }
    if (auto *i = dynamic_cast<InterestPacket *>(pkt)) {
        return MAC_PHY + 16 + (int)strlen(i->getName());
    }
    return MAC_PHY + 32;
}

inline double v11Airtime(int bytes) {
    // preamble + SIGNAL (40 us) + payload at 6 Mbit/s + AIFS and mean backoff
    return 40e-6 + (bytes * 8.0 + 22.0) / 6.0e6 + 110e-6;
}

// ---------------------------------------------------------------------------
// Channel load seen at each receiver. The sender adds the airtime of every
// frame to each node inside its range; a receiver's channel busy ratio (CBR)
// is the airtime it heard in the last 100 ms. Reception succeeds with
//   p = p_dist(d) * (1 - p_coll(CBR))
// where p_dist falls from 1 at half range to 0.3 at the range edge and p_coll
// grows linearly from 0 at CBR 0.3 to 0.9 at CBR 1.0. It is an abstraction of
// CSMA/CA contention, not a symbol-level model; it is what makes a flood cost
// the neighbours something.
// ---------------------------------------------------------------------------
class ChannelState {
  public:
    static ChannelState &instance() { static ChannelState s; return s; }
    void note(int hostId, simtime_t now, double airtime) {
        Slot &s = slots[hostId];
        roll(s, now);
        s.cur += airtime;
    }
    double cbr(int hostId, simtime_t now) {
        auto it = slots.find(hostId);
        if (it == slots.end()) return 0.0;
        roll(it->second, now);
        double frac = (now.dbl() - it->second.bucket * SLOT) / SLOT;   // 0..1 into cur
        double busy = it->second.prev * (1.0 - frac) + it->second.cur;
        double v = busy / SLOT;
        return v > 1.5 ? 1.5 : v;
    }
    void remove(int hostId) { slots.erase(hostId); }
    static double pDist(double d, double range) {
        const double d0 = 0.5 * range;
        if (d <= d0) return 1.0;
        if (d >= range) return 0.3;
        double t = (d - d0) / (range - d0);
        return 1.0 - 0.7 * t * t;
    }
    static double pColl(double cbr) {
        if (cbr <= 0.3) return 0.0;
        double t = (cbr - 0.3) / 0.7;
        if (t > 1.0) t = 1.0;
        return 0.9 * t;
    }
  private:
    static constexpr double SLOT = 0.1;
    struct Slot { long bucket = -1; double cur = 0.0, prev = 0.0; };
    void roll(Slot &s, simtime_t now) {
        long b = (long)(now.dbl() / SLOT);
        if (b == s.bucket) return;
        s.prev = (b == s.bucket + 1) ? s.cur : 0.0;
        s.cur = 0.0;
        s.bucket = b;
    }
    std::unordered_map<int, Slot> slots;
};

// ---------------------------------------------------------------------------
// Ground truth: which hosts are executing an attack right now. Written by
// AttackBase, read only by the dataset writers to label rows.
// ---------------------------------------------------------------------------
class AttackRegistry {
  public:
    static AttackRegistry &instance() { static AttackRegistry r; return r; }
    void setActive(int hostId, const std::string &type) { active[hostId] = type; }
    void clear(int hostId) { active.erase(hostId); }
    const std::string *activeType(int hostId) const {
        auto it = active.find(hostId);
        return it == active.end() ? nullptr : &it->second;
    }
    bool any() const { return !active.empty(); }
  private:
    std::unordered_map<int, std::string> active;
};

// ---------------------------------------------------------------------------
// One output file per run and per view, shared by every node of the run.
// ---------------------------------------------------------------------------
class RunFiles {
  public:
    static RunFiles &instance() { static RunFiles f; return f; }
    // Returns the open file; writes `header` once when the file is created.
    FILE *open(const std::string &path, const std::string &header) {
        if (path.empty()) return nullptr;
        auto it = files.find(path);
        if (it != files.end()) return it->second;
        FILE *f = std::fopen(path.c_str(), "w");
        if (!f) throw cRuntimeError("cannot open dataset file '%s'", path.c_str());
        static char buf[1 << 20];
        (void)buf;
        std::setvbuf(f, nullptr, _IOFBF, 1 << 20);
        std::fputs(header.c_str(), f);
        files[path] = f;
        return f;
    }
    void closeAll() {
        for (auto &kv : files) std::fclose(kv.second);
        files.clear();
    }
    ~RunFiles() { closeAll(); }
  private:
    std::map<std::string, FILE *> files;
};

// A name "exists" when a producer can serve it: catalogue items, RSU periodic
// content, and per-vehicle safety reports. Flood names do not exist.
inline bool v11ContentExists(const std::string &name, int catalogSize) {
    if (name.compare(0, 17, "/safety/accident/") == 0) return true;
    size_t p = name.find("/item/");
    if (p != std::string::npos && p > 0 && name.find('/', 1) == p) {
        const char *num = name.c_str() + p + 6;
        if (!*num) return false;
        char *end = nullptr;
        long k = std::strtol(num, &end, 10);
        return end && *end == '\0' && k >= 0 && k < catalogSize;
    }
    p = name.find("/data/");
    if (p != std::string::npos && p > 0 && name.find('/', 1) == p) {
        const char *num = name.c_str() + p + 6;
        char *end = nullptr;
        std::strtol(num, &end, 10);
        return *num && end && *end == '\0';
    }
    return false;
}

} // namespace veremivndn

#endif
