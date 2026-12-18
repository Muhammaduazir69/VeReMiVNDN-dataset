//
// VeReMiVNDN v1.1 - Routing Information Flood
//
#include "RoutingInfoFlood.h"
#include "../../vndn/node/VehicleController.h"

namespace veremivndn {

Define_Module(RoutingInfoFlood);

RoutingInfoFlood::~RoutingInfoFlood() { cancelAndDelete(floodTimer); }

void RoutingInfoFlood::initialize(int stage) {
    AttackBase::initialize(stage);
    if (stage == 0) {
        announceRate = getParameterDouble("announceRate", announceRate);
        prefixesPerAnnouncement = getParameterInt("prefixesPerAnnouncement", prefixesPerAnnouncement);
        routeLifetime = getParameterDouble("routeLifetime", routeLifetime);
        ttl = getParameterInt("ttl", ttl);
        namespaceSize = getParameterInt("namespaceSize", namespaceSize);
    }
}

VehicleController *RoutingInfoFlood::ctl() {
    return dynamic_cast<VehicleController *>(getParentModule()->getSubmodule("controller"));
}

void RoutingInfoFlood::startAttack() {
    logAttackEvent("START", "forged announcement flood");
    if (!floodTimer) floodTimer = new cMessage("routeFloodTimer");
    scheduleAt(simTime() + uniform(0.0, 1.0 / announceRate), floodTimer);
    stats.attacksLaunched++;
}

void RoutingInfoFlood::stopAttack() {
    if (floodTimer) cancelEvent(floodTimer);
}

void RoutingInfoFlood::handleMessage(cMessage *msg) {
    if (msg != floodTimer) { AttackBase::handleMessage(msg); return; }
    if (!attackActive) return;
    if (shouldExecuteBasedOnIntensity()) {
        if (VehicleController *c = ctl()) {
            static const char *roots[] = {"/traffic", "/info", "/content", "/emergency", "/location"};
            std::string list;
            for (int k = 0; k < prefixesPerAnnouncement; ++k) {
                if (!list.empty()) list += ",";
                list += std::string(roots[intuniform(0, 4)]) + "/r" + std::to_string(intuniform(0, namespaceSize - 1));
            }
            PrefixAnnouncement *a = new PrefixAnnouncement("PrefixAnnouncement");
            a->setName(list.c_str());
            a->setPrefixList(list.c_str());
            a->setOriginId(c->nodeName().c_str());
            a->setSeq(seq++);
            a->setCost(0);
            a->setTtl(ttl);
            a->setRouteLifetime(routeLifetime);
            a->setIsSigned(true);
            a->setSignature(("SIG_" + c->nodeName()).c_str());
            a->setTimestamp(simTime());
            a->setGtForged(true);
            c->injectRaw(a, "");
            ++announcements;
            fabricatedRoutes += prefixesPerAnnouncement;
            stats.packetsGenerated++;
        }
    }
    scheduleAt(simTime() + exponential(1.0 / announceRate), floodTimer);
}

void RoutingInfoFlood::finish() {
    AttackBase::finish();
    recordScalar("floodAnnouncements", announcements);
    recordScalar("floodFabricatedRoutes", fabricatedRoutes);
}

} // namespace veremivndn
