//
// VeReMiVNDN - Replay attack on overheard Data
//

#include "ReplayAttack.h"
#include "../../vndn/node/VehicleController.h"

namespace veremivndn {

Define_Module(ReplayAttack);

ReplayAttack::~ReplayAttack()
{
    cancelAndDelete(replayTimer);
    for (auto &c : buffer) delete c.pkt;
}

void ReplayAttack::initialize(int stage)
{
    AttackBase::initialize(stage);
    if (stage == 0) {
        targetPrefix      = getParameter("targetPrefix", "/info");
        replayDelay       = getParameterDouble("replayDelay", 15.0);
        replayProbability = getParameterDouble("replayProbability", 0.6);
        maxBuffer         = getParameterInt("maxBuffer", 200);
        minStaleAge       = getParameterDouble("minStaleAge", 12.0);
        packetReplayedSignal = registerSignal("packetReplayed");
        packetCapturedSignal = registerSignal("packetCaptured");
    }
}

void ReplayAttack::startAttack()
{
    logAttackEvent("START", "replaying overheard Data under " + targetPrefix);
    if (!replayTimer) {
        replayTimer = new cMessage("replayTimer");
        scheduleAt(simTime() + checkInterval, replayTimer);
    }
    stats.attacksLaunched++;
}

void ReplayAttack::stopAttack()
{
    cancelAndDelete(replayTimer);
    replayTimer = nullptr;
}

void ReplayAttack::onOverheard(cPacket *pkt)
{
    Enter_Method_Silent();
    if (!attackActive) return;
    auto *d = dynamic_cast<DataPacket *>(pkt);
    if (!d) return;
    auto *ctl = dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
    const std::string name = d->getName();
    if (name.rfind(targetPrefix, 0) != 0) return;
    if (ctl && ctl->nodeName() == d->getSignerId()) return;   // not its own content
    if (bufferedNames.count(name)) return;
    if ((int)buffer.size() >= maxBuffer) {
        bufferedNames.erase(buffer.front().pkt->getName());
        delete buffer.front().pkt;
        buffer.pop_front();
    }
    buffer.push_back(Captured{simTime(), d->dup()});
    bufferedNames.insert(name);
    ++captured;
    emit(packetCapturedSignal, 1L);
}

void ReplayAttack::handleMessage(cMessage *msg)
{
    if (msg != replayTimer) { AttackBase::handleMessage(msg); return; }

    auto *ctl = dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
    while (!buffer.empty() && (simTime() - buffer.front().at).dbl() >= replayDelay) {
        Captured c = buffer.front();
        buffer.pop_front();
        bufferedNames.erase(c.pkt->getName());
        if (ctl && uniform(0.0, 1.0) < replayProbability) {
            // Re-broadcast unchanged; the attacker is the link-layer sender,
            // the original producer remains the signer.
            c.pkt->setGtReplayed(true);
            ctl->injectRaw(c.pkt, "");
            ++replayed;
            stats.packetsGenerated++;
            emit(packetReplayedSignal, 1L);
        } else {
            delete c.pkt;
            ++skipped;
        }
    }
    scheduleAt(simTime() + checkInterval, replayTimer);
}

void ReplayAttack::answerInterest(InterestPacket *interest)
{
    Enter_Method_Silent();
    if (!attackActive) return;
    const std::string name = interest->getName();
    if (!bufferedNames.count(name)) return;
    for (const Captured &c : buffer) {
        if (name != c.pkt->getName()) continue;
        if ((simTime() - c.at).dbl() < minStaleAge) return;   // not stale yet
        if (uniform(0.0, 1.0) >= replayProbability) return;
        auto *ctl = dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
        if (!ctl) return;
        DataPacket *copy = c.pkt->dup();
        copy->setGtReplayed(true);
        ctl->injectRaw(copy, "");
        ++answered; ++replayed;
        stats.packetsGenerated++;
        emit(packetReplayedSignal, 1L);
        return;
    }
}

void ReplayAttack::finish()
{
    AttackBase::finish();
    recordScalar("replayCaptured", captured);
    recordScalar("replayReplayed", replayed);
    recordScalar("replaySkipped", skipped);
    recordScalar("replayAnsweredInterests", answered);
}

} // namespace veremivndn
