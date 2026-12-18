//
// VeReMiVNDN - Selective Forwarding (gray hole) on the relay path
//
// The attacker is a relay. It forwards overheard Interests with a shorter
// deferral than honest relays (a rushing attack, Hu, Perrig and Johnson 2003),
// so that the honest relays that hear it cancel their own copies and the
// matching Data has to come back through it; it then holds the PIT entries, and when the matching
// Data comes back it re-broadcasts only part of it: Data under the target
// prefix is dropped with probability p. Its own application traffic is left
// alone. The controller consults dropRelayedData() for every Data the local
// forwarder hands to the wireless face that this node did not produce.
//

#ifndef __VEREMIVNDN_SELECTIVEFORWARDING_H
#define __VEREMIVNDN_SELECTIVEFORWARDING_H

#include "../AttackBase.h"
#include "../../ndn/packets/NdnPackets_m.h"
#include <string>

namespace veremivndn {

class SelectiveForwarding : public AttackBase
{
  private:
    double dropProbability = 0.6;
    double rushDeferMax = 0.002;       // relay deferral drawn from [0, rushDeferMax]; 0 disables
    std::string targetPrefix = "/safety";
    long relayedSeen = 0, relayedTargeted = 0, relayedDropped = 0;

    simsignal_t packetDroppedSignal;
    simsignal_t grayHoleActiveSignal;

  protected:
    virtual void initialize(int stage) override;
    virtual void finish() override;
    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override {}
    virtual cMessage* manipulatePacket(cMessage *msg) override { return msg; }

  public:
    // True if the relayed Data must be discarded instead of re-broadcast.
    bool dropRelayedData(DataPacket *data);
    // Upper bound of the rushing relay deferral while the attack is active,
    // or a negative value when the node should defer like an honest relay.
    double rushDeferral() const { return (attackActive && rushDeferMax > 0) ? rushDeferMax : -1.0; }
};

} // namespace veremivndn

#endif
