//
// VeReMiVNDN - Cache privacy leakage (timing side channel)
//

#include "CachePrivacyLeakage.h"
#include "../../vndn/node/VehicleController.h"
#include <climits>

namespace veremivndn {

Define_Module(CachePrivacyLeakage);

CachePrivacyLeakage::~CachePrivacyLeakage()
{
    cancelAndDelete(probeTimer);
}

void CachePrivacyLeakage::initialize(int stage)
{
    AttackBase::initialize(stage);
    if (stage == 0) {
        probeInterval = getParameterDouble("probeInterval", 0.25);
        rttThreshold  = getParameterDouble("rttThreshold", 0.010);
        targetPrefix  = getParameter("targetPrefix", "");
        privacyLeakageSignal = registerSignal("privacyLeakage");
    }
}

void CachePrivacyLeakage::startAttack()
{
    logAttackEvent("START", "cache-timing probes on overheard names");
    if (!probeTimer) {
        probeTimer = new cMessage("probeTimer");
        scheduleAt(simTime() + probeInterval, probeTimer);
    }
    stats.attacksLaunched++;
}

void CachePrivacyLeakage::stopAttack()
{
    cancelAndDelete(probeTimer);
    probeTimer = nullptr;
}

void CachePrivacyLeakage::onOverheard(cPacket *pkt)
{
    Enter_Method_Silent();
    if (!attackActive) return;
    simtime_t now = simTime();

    // Neighbors are learned from their beacons; nothing about what they
    // requested is learned from the air.
    if (auto *b = dynamic_cast<BeaconPacket *>(pkt)) {
        std::string who = b->getSenderId();
        if (who.rfind("vehicle[", 0) == 0) neighbors[who] = now;
        return;
    }

    // A reply to one of our probes: time it and infer hit or miss.
    auto *d = dynamic_cast<DataPacket *>(pkt);
    if (!d) return;
    auto pr = pending.find(d->getName());
    if (pr == pending.end()) return;
    double rtt = (now - pr->second).dbl();
    bool hit = rtt < rttThreshold;
    bool truth = d->getServedFromCache();   // evaluation only
    ++replies;
    if (hit) ++inferredHit;
    if (truth) ++truthHit;
    if (hit == truth) ++correct;
    pending.erase(pr);
    emit(privacyLeakageSignal, 1L);
}

void CachePrivacyLeakage::handleMessage(cMessage *msg)
{
    if (msg != probeTimer) { AttackBase::handleMessage(msg); return; }
    simtime_t now = simTime();
    for (auto it = neighbors.begin(); it != neighbors.end(); )
        if ((now - it->second).dbl() > learnWindow) it = neighbors.erase(it); else ++it;
    for (auto it = pending.begin(); it != pending.end(); )
        if ((now - it->second).dbl() > probeTimeout) it = pending.erase(it); else ++it;

    auto *ctl = dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
    if (ctl && !neighbors.empty()) {
        // Guess one of a neighbor's personal content names. The naming scheme
        // (/safety/accident/<vehicle>/<n>) is public, the request counter n is
        // not: at the benign rate of one request every 2 s it is at most t/2,
        // and the attacker guesses it uniformly. A fast reply means a nearby
        // cache holds the name, i.e. the neighbor asked for it recently.
        auto it = neighbors.begin();
        std::advance(it, intuniform(0, (int)neighbors.size() - 1));
        int nmax = std::max(1, (int)(now.dbl() / 2.0));
        std::string name = "/safety/accident/" + it->first + "/" +
                           std::to_string(intuniform(0, nmax));
        if (!pending.count(name)) {
            InterestPacket *probe = new InterestPacket();
            probe->setName(name.c_str());
            probe->setNonce(intrand(INT_MAX));
            probe->setInterestLifetime(probeTimeout);
            probe->setTimestamp(now);
            probe->setHopCount(1);            // looks like an originated Interest
            pending[name] = now;
            ctl->injectRaw(probe, "");
            ++probes;
            stats.packetsGenerated++;
        }
    }
    scheduleAt(now + probeInterval, probeTimer);
}

void CachePrivacyLeakage::finish()
{
    AttackBase::finish();
    recordScalar("privacyProbes", probes);
    recordScalar("privacyReplies", replies);
    recordScalar("privacyInferredHits", inferredHit);
    recordScalar("privacyTrueHits", truthHit);
    recordScalar("privacyCorrectInferences", correct);
    recordScalar("privacyInferenceAccuracy", replies ? (double)correct / replies : 0.0);
}

} // namespace veremivndn
