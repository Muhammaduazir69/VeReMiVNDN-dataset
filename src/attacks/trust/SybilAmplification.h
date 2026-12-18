//
// VeReMiVNDN - Sybil amplification
//
// One vehicle announces N_S forged identities. Each identity beacons its own
// sequence-numbered presence from a position within a few metres of the
// attacker, and during request bursts every identity asks for the same
// attacker-chosen content. The frames are transmitted directly on the medium
// under the forged link-layer identity, so neighbors see N_S distinct
// requesters where there is one, which inflates the apparent popularity of the
// target content and spreads the attacker's activity across identities.
//

#ifndef __VEREMIVNDN_SYBILAMPLIFICATION_H
#define __VEREMIVNDN_SYBILAMPLIFICATION_H

#include "../AttackBase.h"
#include "../../ndn/packets/NdnPackets_m.h"
#include <string>
#include <vector>

namespace veremivndn {

class SybilAmplification : public AttackBase
{
  private:
    int numSybilIds = 12;
    std::string targetContent = "/traffic";
    int targetItems = 5;              // attacker-chosen names to amplify
    double beaconInterval = 0.5;      // s per forged identity
    double burstMeanGap = 0.5;        // s, exponential gap between request bursts
    double spoofRadius = 10.0;        // m around the attacker's true position

    struct Identity { std::string id; double dx, dy; int seq; };
    std::vector<Identity> ids;
    cMessage *beaconTimer = nullptr, *burstTimer = nullptr;
    long beaconsSent = 0, requestsSent = 0, bursts = 0;

  protected:
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override {}
    virtual cMessage* manipulatePacket(cMessage *msg) override { return msg; }

  public:
    virtual ~SybilAmplification();
};

} // namespace veremivndn

#endif
