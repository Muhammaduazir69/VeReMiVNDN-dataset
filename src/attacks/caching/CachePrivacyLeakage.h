//
// VeReMiVNDN - Cache privacy leakage (timing side channel)
//
// The attacker learns which vehicles are nearby from their beacons, guesses
// names of their personal content (the naming scheme is public, the request
// counter is not), probes nearby caches for them at a fixed cadence and times
// the replies. A reply faster than the timing threshold means a cache
// held the name, i.e. somebody nearby requested it recently. Probes are sent
// directly on the medium so that the attacker's own forwarder keeps no PIT
// state and cannot answer its own probes.
//

#ifndef __VEREMIVNDN_CACHEPRIVACYLEAKAGE_H
#define __VEREMIVNDN_CACHEPRIVACYLEAKAGE_H

#include "../AttackBase.h"
#include "../../ndn/packets/NdnPackets_m.h"
#include <deque>
#include <map>
#include <string>

namespace veremivndn {

class CachePrivacyLeakage : public AttackBase
{
  private:
    double probeInterval = 0.25;      // s between probes
    double rttThreshold = 0.010;      // s, hit if the reply is faster
    double learnWindow = 10.0;        // s a learned name stays a probe target
    double probeTimeout = 1.0;        // s without reply -> no inference
    std::string targetPrefix = "";    // "" = any name

    std::map<std::string, simtime_t> neighbors;              // beaconing vehicles
    std::map<std::string, simtime_t> pending;                // probe name -> send time
    cMessage *probeTimer = nullptr;
    long probes = 0, replies = 0, inferredHit = 0, correct = 0, truthHit = 0;

    simsignal_t privacyLeakageSignal;

  protected:
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override {}
    virtual cMessage* manipulatePacket(cMessage *msg) override { return msg; }

  public:
    virtual ~CachePrivacyLeakage();
    virtual void onOverheard(cPacket *pkt) override;
};

} // namespace veremivndn

#endif
