//
// DataOnAir.h - per-node record of when Data for a name was last on the air
//
// On a broadcast medium one Data transmission reaches every requester within
// range, so a node that holds a copy must not answer the same name again while
// a recent transmission is still being delivered. Any Interest that arrives
// within the window (delivery latency of at most 5 ms plus at most 3 ms of
// jitter, so 10 ms) was already in flight when that Data went out, and its
// sender receives that Data. Without this, a burst of Interests for one name
// (a Sybil burst sends 12 within a few milliseconds) was answered once per
// Interest by every cache in range.
//

#ifndef __VEREMIVNDN_DATAONAIR_H
#define __VEREMIVNDN_DATAONAIR_H

#include <omnetpp.h>
#include <string>
#include <unordered_map>

namespace veremivndn {

class DataOnAir {
  public:
    void mark(const std::string &name, omnetpp::simtime_t now) {
        last[name] = now;
        if (++marks % 4096 == 0) prune(now);
    }
    bool recent(const std::string &name, omnetpp::simtime_t now, double window) const {
        auto it = last.find(name);
        return it != last.end() && (now - it->second).dbl() < window;
    }
    long suppressed = 0;

  private:
    void prune(omnetpp::simtime_t now) {
        for (auto it = last.begin(); it != last.end(); )
            if ((now - it->second).dbl() > 1.0) it = last.erase(it); else ++it;
    }
    std::unordered_map<std::string, omnetpp::simtime_t> last;
    long marks = 0;
};

} // namespace veremivndn

#endif
