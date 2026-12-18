//
// VeReMiVNDN - Replay attack on overheard Data
//
// The attacker keeps copies of Data packets other producers broadcast under
// the target prefix, holds each one past its freshness period, and then
// re-broadcasts it unchanged: same name, payload, signer, signature and
// producer timestamp. The signature still verifies, so a consumer with a
// pending Interest for that name accepts content that is no longer fresh.
//

#ifndef __VEREMIVNDN_REPLAYATTACK_H
#define __VEREMIVNDN_REPLAYATTACK_H

#include "../AttackBase.h"
#include "../../ndn/packets/NdnPackets_m.h"
#include <deque>
#include <set>
#include <string>

namespace veremivndn {

class ReplayAttack : public AttackBase
{
  private:
    std::string targetPrefix = "/info";
    double replayDelay = 15.0;        // s held before replay (beyond 10 s freshness)
    double replayProbability = 0.6;
    int maxBuffer = 200;
    double checkInterval = 0.5;

    struct Captured { simtime_t at; DataPacket *pkt; };
    std::deque<Captured> buffer;
    std::set<std::string> bufferedNames;
    cMessage *replayTimer = nullptr;
    long captured = 0, replayed = 0, skipped = 0;

    simsignal_t packetReplayedSignal, packetCapturedSignal;

  protected:
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override {}
    virtual cMessage* manipulatePacket(cMessage *msg) override { return msg; }

  public:
    // v1.1: answer an overheard Interest with a stale captured copy, racing
    // the honest answer. Never consumes the Interest.
    void answerInterest(InterestPacket *interest);
    double minStaleAge = 12.0;
    long answered = 0;
    virtual ~ReplayAttack();
    virtual void onOverheard(cPacket *pkt) override;
};

} // namespace veremivndn

#endif
