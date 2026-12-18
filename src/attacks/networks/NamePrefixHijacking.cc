//
// VeReMiVNDN v1.1 - Name Prefix Hijacking
//
#include "NamePrefixHijacking.h"
#include "../../vndn/node/VehicleController.h"
#include "../../ndn/packets/Payload.h"

namespace veremivndn {

Define_Module(NamePrefixHijacking);

NamePrefixHijacking::~NamePrefixHijacking() { cancelAndDelete(advTimer); }

void NamePrefixHijacking::initialize(int stage) {
    AttackBase::initialize(stage);
    if (stage == 0) {
        prefixes = getParameter("hijackedPrefixes", prefixes);
        advertisementRate = getParameterDouble("advertisementRate", advertisementRate);
        advertisedCost = getParameterInt("advertisedCost", advertisedCost);
        routeLifetime = getParameterDouble("routeLifetime", routeLifetime);
        ttl = getParameterInt("ttl", ttl);
        mitm = getParameter("mode", "blackhole") == "mitm";
        // ';' separates prefixes inside the JSON parameter string, because
        // the parameter parser splits on ','.
        for (char &c : prefixes) if (c == ';') c = ',';
    }
}

VehicleController *NamePrefixHijacking::ctl() {
    return dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
}

void NamePrefixHijacking::startAttack() {
    logAttackEvent("START", "announcing " + prefixes);
    if (!advTimer) advTimer = new cMessage("hijackAdvTimer");
    scheduleAt(simTime() + uniform(0.0, 1.0 / advertisementRate), advTimer);
    stats.attacksLaunched++;
}

void NamePrefixHijacking::stopAttack() {
    if (advTimer) cancelEvent(advTimer);
}

void NamePrefixHijacking::handleMessage(cMessage *msg) {
    if (msg != advTimer) { AttackBase::handleMessage(msg); return; }
    if (!attackActive) return;
    if (VehicleController *c = ctl()) {
        PrefixAnnouncement *a = new PrefixAnnouncement("PrefixAnnouncement");
        a->setName(prefixes.c_str());
        a->setPrefixList(prefixes.c_str());
        a->setOriginId(c->nodeName().c_str());
        a->setSeq(seq++);
        a->setCost(advertisedCost);
        a->setTtl(ttl);
        a->setRouteLifetime(routeLifetime);
        // An insider holds a valid credential, so the announcement is signed
        // correctly: signature checking does not stop this attack.
        a->setIsSigned(true);
        a->setSignature(("SIG_" + c->nodeName()).c_str());
        a->setTimestamp(simTime());
        a->setGtForged(true);
        c->injectRaw(a, "");
        ++announcements;
        stats.packetsGenerated++;
    }
    scheduleAt(simTime() + exponential(1.0 / advertisementRate), advTimer);
}

bool NamePrefixHijacking::interceptDesignated(InterestPacket *interest) {
    Enter_Method_Silent();
    if (!attackActive) return false;
    ++designatedSeen;
    if (!shouldExecuteBasedOnIntensity()) return false;
    std::string name = interest->getName();
    bool covered = false;
    size_t start = 0;
    while (start <= prefixes.size()) {
        size_t comma = prefixes.find(',', start);
        std::string p = prefixes.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        if (!p.empty() && name.compare(0, p.size(), p) == 0) { covered = true; break; }
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    if (!covered) return false;
    if (mitm) {
        if (VehicleController *c = ctl()) {
            DataPacket *d = new DataPacket("ForgedData");
            d->setName(interest->getName());
            d->setContent(randomPayload(this).c_str());
            d->setContentLength(256);
            d->setTimestamp(simTime());
            d->setFreshnessPeriod(10.0);
            // claims an RSU as signer but cannot produce its signature
            d->setIsSigned(true);
            d->setSignerId("RSU_0");
            d->setSignature(("SIG_" + c->nodeName()).c_str());
            d->setIsCacheable(true);
            c->injectRaw(d, "");
            ++forgedData;
            stats.packetsGenerated++;
        }
    }
    ++dropped;
    stats.packetsDropped++;
    delete interest;
    return true;
}

void NamePrefixHijacking::finish() {
    AttackBase::finish();
    recordScalar("hijackAnnouncements", announcements);
    recordScalar("hijackDesignatedSeen", designatedSeen);
    recordScalar("hijackDropped", dropped);
    recordScalar("hijackForgedData", forgedData);
}

} // namespace veremivndn
