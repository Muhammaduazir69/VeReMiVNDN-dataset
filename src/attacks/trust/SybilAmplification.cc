//
// VeReMiVNDN - Sybil amplification
//

#include "SybilAmplification.h"
#include "../../vndn/node/VehicleController.h"
#include <climits>

namespace veremivndn {

Define_Module(SybilAmplification);

SybilAmplification::~SybilAmplification()
{
    cancelAndDelete(beaconTimer);
    cancelAndDelete(burstTimer);
}

void SybilAmplification::initialize(int stage)
{
    AttackBase::initialize(stage);
    if (stage == 0) {
        numSybilIds    = getParameterInt("numSybilIds", 12);
        targetContent  = getParameter("targetContent", "/traffic");
        targetItems    = getParameterInt("targetItems", 5);
        beaconInterval = getParameterDouble("beaconInterval", 0.1);
        burstMeanGap   = getParameterDouble("burstMeanGap", 0.5);
        spoofRadius    = getParameterDouble("spoofRadius", 10.0);
    }
}

void SybilAmplification::startAttack()
{
    auto *ctl = dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
    const std::string me = ctl ? ctl->nodeName() : getParentModule()->getFullName();
    ids.clear();
    for (int i = 0; i < numSybilIds; ++i) {
        double r = uniform(0.0, spoofRadius), a = uniform(0.0, 2 * M_PI);
        ids.push_back(Identity{"SYBIL_" + me + "_" + std::to_string(i),
                               r * std::cos(a), r * std::sin(a), 0});
    }
    logAttackEvent("START", std::to_string(numSybilIds) + " forged identities");
    if (!beaconTimer) { beaconTimer = new cMessage("sybilBeacon"); scheduleAt(simTime() + uniform(0, beaconInterval), beaconTimer); }
    if (!burstTimer)  { burstTimer  = new cMessage("sybilBurst");  scheduleAt(simTime() + exponential(burstMeanGap), burstTimer); }
    stats.attacksLaunched++;
}

void SybilAmplification::stopAttack()
{
    cancelAndDelete(beaconTimer); beaconTimer = nullptr;
    cancelAndDelete(burstTimer);  burstTimer = nullptr;
}

void SybilAmplification::handleMessage(cMessage *msg)
{
    auto *ctl = dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
    if (msg == beaconTimer) {
        if (ctl && attackActive) {
            const Coord &p = ctl->getCurrentPosition();
            for (auto &id : ids) {
                BeaconPacket *b = new BeaconPacket();
                b->setVehicleId(id.id.c_str());
                // Same content and GPS noise as a benign beacon: a forged
                // identity moves with its owner, so it claims the owner's
                // speed and heading, at a small fixed offset.
                b->setLatitude(p.x + id.dx + normal(0.0, 0.5));
                b->setLongitude(p.y + id.dy + normal(0.0, 0.5));
                b->setSpeed(ctl->getCurrentSpeed());
                b->setHeading(ctl->getCurrentHeading());
                b->setSeq(id.seq++);
                b->setTimestamp(simTime());
                ctl->injectRaw(b, id.id);
                ++beaconsSent;
            }
        }
        scheduleAt(simTime() + beaconInterval, beaconTimer);
    }
    else if (msg == burstTimer) {
        if (ctl && attackActive && uniform(0.0, 1.0) < intensity) {
            // Every identity requests the same attacker-chosen name.
            // Catalog item k lives under prefix k mod 3, so /traffic holds the
            // items 0, 3, 6, ...: promote the first targetItems of them.
            std::string name = targetContent + "/item/" + std::to_string(3 * intuniform(0, targetItems - 1));
            for (auto &id : ids) {
                InterestPacket *it = new InterestPacket();
                it->setName(name.c_str());
                it->setNonce(intrand(INT_MAX));
                it->setInterestLifetime(4.0);
                it->setTimestamp(simTime());
                it->setHopCount(1);
                ctl->injectRaw(it, id.id);
                ++requestsSent;
            }
            ++bursts;
            stats.packetsGenerated += ids.size();
        }
        scheduleAt(simTime() + exponential(burstMeanGap), burstTimer);
    }
    else {
        AttackBase::handleMessage(msg);
    }
}

void SybilAmplification::finish()
{
    AttackBase::finish();
    recordScalar("sybilIdentities", (double)ids.size());
    recordScalar("sybilBeaconsSent", beaconsSent);
    recordScalar("sybilRequestsSent", requestsSent);
    recordScalar("sybilBursts", bursts);
}

} // namespace veremivndn
