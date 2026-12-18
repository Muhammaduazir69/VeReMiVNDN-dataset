//
// Payload.h - random content bodies for simulated Data packets.
//
// Every producer, honest or not, fills a Data packet with the same kind of
// body: n bytes drawn uniformly from the printable ASCII range with the
// module's own RNG. A body built from the producer's name, as earlier builds
// did, gave every producer a constant and distinct payload entropy, which a
// detector could use to recognize identities instead of behavior.
//
#ifndef __VEREMIVNDN_PAYLOAD_H
#define __VEREMIVNDN_PAYLOAD_H

#include <omnetpp.h>
#include <string>

namespace veremivndn {

inline std::string randomPayload(omnetpp::cComponent *c, int n = 256) {
    std::string s(n, ' ');
    for (int i = 0; i < n; ++i) s[i] = (char)c->intuniform(32, 126);
    return s;
}

} // namespace veremivndn

#endif
