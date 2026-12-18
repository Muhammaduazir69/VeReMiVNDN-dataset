//
// VeReMiVNDN - Vehicle Controller Implementation
// Handles vehicle application logic with VEINS and NDN integration
//

#include "VehicleController.h"
#include "../../ndn/tables/PIT.h"
#include "../../attacks/crosslayer/SelectiveForwarding.h"
#include "../../attacks/networks/NamePrefixHijacking.h"
#include "../../attacks/data/ReplayAttack.h"
#include "../../attacks/crosslayer/JammingMedium.h"
#include "NeighborIndex.h"
#include "../../ndn/tables/CS.h"
#include "../../ndn/packets/Payload.h"
#include "../../ids/features/FeatureExtractor.h"
#include "../../trident/TrustRegistry.h"
#include "../../attacks/AttackBase.h"
#include "../../ndn/tables/FIB.h"

namespace veremivndn {

// Resolve a node's current position. Display-string coordinates are only
// maintained when a GUI canvas is active, so Cmdenv runs must read the
// mobility module directly; RSUs expose static x/y parameters instead.
static bool nodePositionOf(cModule *host, double &x, double &y) {
    if (!host) return false;
    cModule *mob = host->getSubmodule("mobility");
    if (!mob) {
        // Static RSU without a mobility submodule: position is a parameter.
        if (host->hasPar("rsuPosX") && host->hasPar("rsuPosY")) {
            x = host->par("rsuPosX").doubleValue();
            y = host->par("rsuPosY").doubleValue();
            return true;
        }
        return false;
    }
    if (auto *bm = dynamic_cast<veins::BaseMobility *>(mob)) {
        veins::Coord c = bm->getPositionAt(simTime());
        x = c.x; y = c.y;
        return true;
    }
    if (mob->hasPar("x") && mob->hasPar("y")) {
        x = mob->par("x").doubleValue();
        y = mob->par("y").doubleValue();
        return true;
    }
    return false;
}

Define_Module(VehicleController);

VehicleController::VehicleController()
    : beaconTimer(nullptr), requestTimer(nullptr), mobilityUpdateTimer(nullptr),
      requestCounter(0), packetsSent(0), packetsReceived(0),
      isContentProducer(false), mobility(nullptr), traci(nullptr),
      traciVehicle(nullptr), currentSpeed(0.0), currentHeading(0.0),
      currentLaneIndex(0), communicationRange(500.0),
      trustReg(nullptr), tridentIsolation(false), selfAttack(nullptr),
      interestsIssued(0), interestsSatisfied(0), interestsExpired(0),
      framesDroppedQuarantine(0), pendingSweepTimer(nullptr) {}

VehicleController::~VehicleController() {
    NeighborIndex::instance().remove(getParentModule());
    cancelAndDelete(beaconTimer);
    cancelAndDelete(requestTimer);
    cancelAndDelete(mobilityUpdateTimer);
    cancelAndDelete(pendingSweepTimer);
    cancelAndDelete(advTimer);
    cancelAndDelete(teleTimer);
    ChannelState::instance().remove(getParentModule()->getId());
    for (auto &kv : pendingRelays) {
        delete static_cast<std::string *>(kv.second.timer->getContextPointer());
        cancelAndDelete(kv.second.timer);
        delete kv.second.pkt;
    }
    for (auto &kv : pendingCacheAnswers) {
        cancelAndDelete(kv.second.timer);
        delete kv.second.pkt;
    }
}

void VehicleController::initialize() {
    producerDelay = par("producerDelay").doubleValue();
    // Get gate IDs
    ndnInGate = findGate("ndnIn");
    ndnOutGate = findGate("ndnOut");
    wireInGate = findGate("wireIn");
    wireOutGate = findGate("wireOut");
    lowerLayerInGate = findGate("lowerLayerIn");
    lowerLayerOutGate = findGate("lowerLayerOut");
    lowerControlInGate = findGate("lowerControlIn");
    lowerControlOutGate = findGate("lowerControlOut");
    directInGate = findGate("directIn");

    // Configuration
    vehicleId = par("vehicleId").stdstringValue();
    if (vehicleId.empty()) {
        vehicleId = "V_" + std::to_string(getParentModule()->getIndex());
    }

    isContentProducer = par("isContentProducer");
    isForwarder        = par("isForwarder");
    catalogSize        = par("catalogSize");
    catalogZipfAlpha   = par("catalogZipfAlpha");
    uniqueNameFraction = par("uniqueNameFraction");
    maxRelayHops       = par("maxRelayHops");
    validDataRequiresRsuSigner = par("validDataRequiresRsuSigner");
    buildZipfCdf();
    beaconInterval = par("beaconInterval");
    // Radio range from the network parameter (it was hard-coded at 500 m
    // while the configuration and the features used 800 m).
    communicationRange = networkCommRange();
    metricsStart = par("metricsStartTime");
    createdAt = simTime();
    cacheAnswerDeferMax = par("cacheAnswerDeferMax").doubleValue();
    if (cModule *nn = getParentModule()->getSubmodule("ndnNode"))
        localCs = nn->getSubmodule("cs");

    // Parse produced prefixes
    if (isContentProducer) {
        std::string prefixStr = par("producedPrefixes").stdstringValue();
        size_t pos = 0;
        while ((pos = prefixStr.find(',')) != std::string::npos) {
            std::string prefix = prefixStr.substr(0, pos);
            prefix.erase(0, prefix.find_first_not_of(" \t"));
            prefix.erase(prefix.find_last_not_of(" \t") + 1);
            if (!prefix.empty()) producedPrefixes.push_back(prefix);
            prefixStr.erase(0, pos + 1);
        }
        if (!prefixStr.empty()) {
            prefixStr.erase(0, prefixStr.find_first_not_of(" \t"));
            prefixStr.erase(prefixStr.find_last_not_of(" \t") + 1);
            producedPrefixes.push_back(prefixStr);
        }
    }

    // Schedule timers
    beaconTimer = new cMessage("vehicleBeaconTimer");
    scheduleAt(simTime() + beaconInterval, beaconTimer);

    // Every vehicle is a consumer. The published model made content producers
    // pure servers that never issued a request, which is unrealistic (a vehicle
    // both publishes what it senses and asks for what it needs) and, more
    // importantly for evaluation, left producer-role attackers almost invisible
    // to neighbouring monitors: a node that only answers Interests routed to it
    // transmits far less often than one that also requests.
    requestTimer = new cMessage("vehicleRequestTimer");
    scheduleAt(simTime() + uniform(1.0, 3.0), requestTimer);

    // Register signals FIRST (before calling initializeMobility which may emit signals)
    positionUpdateSignal = registerSignal("positionUpdate");
    speedChangeSignal = registerSignal("speedChange");
    laneChangeSignal = registerSignal("laneChange");
    neighborDiscoveredSignal = registerSignal("neighborDiscovered");

    // Initialize VEINS mobility (may emit signals during updateMobilityState)
    initializeMobility();

    // Schedule mobility update timer
    mobilityUpdateTimer = new cMessage("mobilityUpdateTimer");
    scheduleAt(simTime() + 0.1, mobilityUpdateTimer);

    // ---- TRIDENT-VNDN data-plane wiring ----
    myNodeName = getParentModule()->getFullName();   // e.g. "vehicle[5]"
    trustReg = TrustRegistry::get(this);             // null if registry absent
    tridentIsolation = (trustReg != nullptr);        // isolate only when present
    selfAttack = dynamic_cast<AttackBase*>(getParentModule()->getSubmodule("attackModule"));
    attackTargetPrefix = "/safety";                  // prefix attackers serve/poison

    // Adversary activity window, read straight from the parent's attack params
    // (deterministic; does not depend on the attack module pointer).
    cModule *par = getParentModule();
    nodeIsAttacker = par->hasPar("hasAttackModule") && par->par("hasAttackModule").boolValue();
    attackWinStart = par->hasPar("attackStartTime") ? par->par("attackStartTime").doubleValue() : 0.0;
    double dur     = par->hasPar("attackDuration")  ? par->par("attackDuration").doubleValue()  : 0.0;
    attackWinEnd   = attackWinStart + dur;
    onOffPeriod = hasPar("onOffPeriod") ? this->par("onOffPeriod").doubleValue() : 0.0;
    onOffDuty   = hasPar("onOffDuty") ? this->par("onOffDuty").doubleValue() : 1.0;

    pendingSweepTimer = new cMessage("tridentPendingSweep");
    scheduleAt(simTime() + 1.0, pendingSweepTimer);

    // ---- TrustNet position-falsification setup (VeReMi taxonomy) ----
    posAttackType = hasPar("posAttackType") ? (int)this->par("posAttackType").intValue() : 0;
    posAttackerDensity = hasPar("posAttackerDensity") ? this->par("posAttackerDensity").doubleValue() : 0.0;
    // Randomized attacker selection (avoids any index/spawn-order artifact):
    // each vehicle independently becomes an attacker with probability = density.
    isPosAttacker = (posAttackType != 0) && (uniform(0.0, 1.0) < posAttackerDensity);
    // Stealth: ~40% of attackers falsify at half strength (boundary cases), so the
    // dataset contains hard-to-detect attackers, as in real misbehavior traces.
    posStealth = (isPosAttacker && uniform(0.0, 1.0) < 0.40) ? 0.5 : 1.0;
    hasReported = false;
    lastReportedX = lastReportedY = lastReportedSpeed = 0.0;
    fixedReportX = fixedReportY = 0.0;
    // constant-offset bias chosen once (20..55 m, random sign per axis)
    offsetReportX = uniform(20.0, 55.0) * (intuniform(0,1) ? 1.0 : -1.0);
    offsetReportY = uniform(20.0, 55.0) * (intuniform(0,1) ? 1.0 : -1.0);
    // eventual-stop instant: 25..70% of the sim horizon
    {
        double horizon = 200.0;
        try {
            const char *lim = getEnvir()->getConfig()->getConfigValue("sim-time-limit");
            if (lim && *lim) { double h = SimTime::parse(lim).dbl(); if (h > 0) horizon = h; }
        } catch (...) {}
        stopReportTime = uniform(0.25, 0.70) * horizon;
    }
    stopFrozen = false; stopFrozenX = stopFrozenY = 0.0;
    v11Init();

    EV_INFO << "Vehicle Controller initialized: " << vehicleId << " with advanced mobility"
            << (tridentIsolation ? " [TRIDENT isolation ON]" : "") << endl;
}

void VehicleController::handleMessage(cMessage *msg) {
  try {
    // Self messages (timers)
    if (msg->isSelfMessage()) {
        handleSelfMessage(msg);
    }
    // Frames delivered UP from the forwarder on the application face (face 0):
    // satisfying Data for this consumer, or (for a producer/attacker) an Interest
    // to answer.
    else if (msg->getArrivalGateId() == ndnInGate) {
        handleNDNMessage(msg);
    }
    // Frames the forwarder dispatched toward the wire face (face 1): broadcast
    // them onto the medium. A small medium latency lets an attacker's reply win
    // the PIT race against the slower RSU reply in the undefended case.
    else if (msg->getArrivalGateId() == wireInGate) {
        cPacket *pkt = dynamic_cast<cPacket*>(msg);
        // A gray hole discards part of the Data it should relay back. Only
        // Data this node did not produce itself is a relay candidate.
        if (DataPacket *d = dynamic_cast<DataPacket*>(pkt)) {
            if (auto *sf = dynamic_cast<SelectiveForwarding*>(selfAttack)) {
                if (myNodeName != d->getSignerId() && sf->dropRelayedData(d)) {
                    delete pkt;
                    return;
                }
            }
        }
        if (pkt) deliverToNeighbors(pkt, 0.001);   // 1 ms medium latency
        else delete msg;
    }
    // Frames received over the air, or from the NIC: lift into the forwarder.
    else if (msg->getArrivalGateId() == lowerLayerInGate ||
             msg->getArrivalGateId() == directInGate) {
        handleLowerLayerMessage(msg);
    }
    // Control messages from lower layer
    else if (msg->getArrivalGateId() == lowerControlInGate) {
        handleLowerControlMessage(msg);
    }
    else {
        EV_WARN << "Unknown message arrival gate" << endl;
        delete msg;
    }
  } catch (std::exception &e) {
    FILE *dbg = fopen("results/trident_crash.log", "a");
    if (dbg) { fprintf(dbg, "t=%s %s: %s\n", simTime().str().c_str(),
                       myNodeName.c_str(), e.what()); fclose(dbg); }
    throw;
  }
}

void VehicleController::handleSelfMessage(cMessage *msg) {
    if (msg == beaconTimer) {
        sendBeacon();
        scheduleAt(simTime() + beaconInterval, beaconTimer);
    }
    else if (msg == requestTimer) {
        sendRequest();
        scheduleAt(simTime() + exponential(2.0), requestTimer);
    }
    else if (msg == mobilityUpdateTimer) {
        updateMobilityState();
        NeighborIndex::instance().setCellSize(communicationRange);
        NeighborIndex::instance().upsert(getParentModule(),
                                         currentPosition.x, currentPosition.y,
                                         false, isContentProducer, isForwarder);
        discoverNeighbors();
        cleanupStaleNeighbors();
        scheduleAt(simTime() + 0.1, mobilityUpdateTimer);
    }
    else if (msg == advTimer) {
        v11SendAnnouncement();
        scheduleAt(simTime() + advInterval * uniform(0.9, 1.1), advTimer);
    }
    else if (msg == teleTimer) {
        v11WriteRow();
        scheduleAt(simTime() + 1.0, teleTimer);
    }
    else if (!strcmp(msg->getName(), "readvTimer")) {
        cPacket *a = static_cast<cPacket *>(msg->getContextPointer());
        delete msg;
        ++annReadvertised;
        deliverToNeighbors(a, 0.001);
    }
    else if (!strcmp(msg->getName(), "relayTimer")) {
        fireRelay(msg);
    }
    else if (!strcmp(msg->getName(), "cacheAnswerTimer")) {
        fireCacheAnswer(msg);
    }
    else if (msg == pendingSweepTimer) {
        sweepPendingInterests();
        scheduleAt(simTime() + 1.0, pendingSweepTimer);
    }
    else {
        EV_WARN << "Unknown self message" << endl;
        delete msg;
    }
}

void VehicleController::handleNDNMessage(cMessage *msg) {
    cPacket *pkt = dynamic_cast<cPacket*>(msg);
    if (pkt) {
        processNDNPacket(pkt);
    } else {
        delete msg;
    }
}

void VehicleController::handleLowerLayerMessage(cMessage *msg) {
    cPacket *pkt = dynamic_cast<cPacket*>(msg);
    if (pkt) {
        processWirelessPacket(pkt);
        packetsReceived++;
    } else {
        delete msg;
    }
}

void VehicleController::handleLowerControlMessage(cMessage *msg) {
    // Handle control messages from NIC (e.g., channel busy, transmission status)
    EV_DEBUG << "Received control message from lower layer" << endl;
    delete msg;
}

void VehicleController::processNDNPacket(cPacket *pkt) {
    // Frames delivered UP from the forwarder on the APPLICATION face (face 0).
    //
    //  * Data here = the forwarder satisfied a PIT entry whose incoming face is
    //    this local consumer app. It is the answer to an Interest WE issued.
    //    The first matching Data consumed the PIT (genuine NDN), so we judge it:
    //    a valid (signed, trusted) reply counts as a satisfaction; a poisoned one
    //    means the request failed. This is the real, packet-level ISR.
    //
    //  * Interest here = the forwarder routed an overheard Interest up to the
    //    local PRODUCER app (FIB maps a served prefix to the app face). We answer
    //    with a signed Data on the same face; if this node carries an attackModule
    //    that Data is transformed (poisoned) on its way back into the stack.
    if (DataPacket *d = dynamic_cast<DataPacket*>(pkt)) {
        std::string dname = d->getName();
        auto pit = pendingInterests.find(dname);
        if (pit != pendingInterests.end() && simTime() >= pit->second.expiry) {
            // Arrived after the Interest lifetime: the request had expired.
            if (pit->second.counted) interestsExpired++;
            pendingInterests.erase(pit);
            pit = pendingInterests.end();
        }
        if (pit != pendingInterests.end() && !pit->second.counted) {
            pendingInterests.erase(pit);           // warm-up request: not measured
            pit = pendingInterests.end();
        }
        if (pit != pendingInterests.end()) {
            // Consumer-side effect accounting, used to show that each attack
            // does what its threat model claims: a reply that fails
            // verification is a poisoned delivery; a verified reply whose
            // producer timestamp is already past its freshness period is a
            // stale (replayed) delivery.
            if (v11Telemetry)
                tele.ownSatisfied((simTime() - pit->second.issued).dbl(), isValidData(d), simTime());
            if (isValidData(d)) {
                interestsSatisfied++;
                if (pit->second.inCell) satisfiedInCell++; else satisfiedOutCell++;
                if (d->getGtReplayed()) replayedDeliveries++;
                if (dname.rfind("/safety", 0) == 0) {
                    safetySatisfied++;
                    safetyLatencySum += (simTime() - pit->second.issued).dbl();
                    if (d->getServedFromCache()) safetyViaCache++;
                    else {
                        // RSUs sign as "RSU_i" but transmit as "rsu[i]".
                        std::string signer = d->getSignerId();
                        if (signer.rfind("RSU_", 0) == 0)
                            signer = "rsu[" + signer.substr(4) + "]";
                        if (signer == d->getSenderId()) safetyViaProducer++;
                        else safetyViaRelay++;
                    }
                }
                // A cached copy may legitimately be up to one freshness period
                // older than its producer timestamp, because a Content Store
                // measures freshness from the moment it stored the copy. Only
                // content older than twice the freshness period cannot have
                // come from an honest single cache hop.
                if ((simTime() - d->getTimestamp()) > 2 * d->getFreshnessPeriod())
                    staleDeliveries++;
            } else {
                poisonedDeliveries++;
                if (d->getServedFromCache()) poisonedFromCache++;
            }
            pendingInterests.erase(pit);            // consumer request resolved
        }
        delete pkt;
        return;
    }
    if (dynamic_cast<NackPacket*>(pkt)) {
        // No route for one of our own requests: nothing to answer. The pending
        // request is left to expire and is counted as unsatisfied then.
        delete pkt;
        return;
    }
    if (InterestPacket *interest = dynamic_cast<InterestPacket*>(pkt)) {
        // Local producer app answers from its served prefix. An adversarial
        // producer only injects content while its attack window is open
        // (attackStartTime .. +attackDuration); outside that window it stays
        // dormant so the pre/post-attack ISR is governed solely by honest RSUs.
        // Earlier lineages made an attacking producer silent outside its
        // window. In v1.1 an attacker behaves as an honest node whenever it
        // is not attacking, so it differs from its own honest run only while
        // the attack is active.
        if (nodeIsAttacker && !v11ControlPlane) {
            double now = simTime().dbl();
            if (now < attackWinStart || now > attackWinEnd) { delete interest; return; }
            // On-off adversary: inside the window it forges only during the
            // first onOffDuty share of every onOffPeriod and stays silent
            // otherwise, so that its evidence decays and its trust regrows.
            if (onOffPeriod > 0.0 &&
                std::fmod(now - attackWinStart, onOffPeriod) >= onOffDuty * onOffPeriod) {
                delete interest; return;
            }
        }
        if (!answerUnknownNames && !v11ContentExists(interest->getName(), catalogSize)) {
            // No such content: the producer stays silent and the pending
            // entry is left to expire, as for any unsatisfiable Interest.
            delete interest;
            return;
        }
        producerAnswers++;
        DataPacket *data = new DataPacket();
        data->setName(interest->getName());
        data->setContent(randomPayload(this).c_str());
        data->setContentLength(256);
        data->setTimestamp(simTime());
        data->setFreshnessPeriod(10.0);
        data->setIsSigned(true);
        data->setSignerId(myNodeName.c_str());
        data->setSignature(("SIG_" + myNodeName).c_str());
        data->setTrustScore(1.0);
        data->setIsCacheable(true);
        // Producing fresh content costs time (assembly and signing), which is
        // what separates a cache hit from a producer answer in the timing side
        // channel. The delay is jittered by +/- one third.
        if (producerDelay > 0.0)
            sendDelayed(data, producerDelay * uniform(0.67, 1.33), ndnOutGate);
        else
            sendToNDN(data);
        delete interest;
        return;
    }
    delete pkt;                   // Beacons/NACKs need no wire egress here
}

void VehicleController::deliverToNeighbors(cPacket *pkt, double delaySec) {
    if (DataPacket *dp = dynamic_cast<DataPacket*>(pkt)) dataOnAir.mark(dp->getName(), simTime());
    // Broadcast a frame over the shared medium (a single collision-domain
    // abstraction standing in for 802.11p, which is not configured to carry raw
    // NDN cPackets in this build). sendDirect drops the frame on each peer's
    // directIn, where it is lifted into that peer's real forwarder.
    //
    //   * An INTEREST reaches the content-resolution plane: every RSU plus every
    //     vehicle that is a content producer (e.g. an attacker serving /safety).
    //     Pure consumers ignore overheard Interests, so they are skipped here,
    //     which also bounds fan-out and prevents re-broadcast storms.
    //   * A DATA reply reaches every vehicle, so the requesting consumer hears it.
    //
    // The transmitter identity is stamped so receivers can attribute content
    // integrity (belief) and honour TRIDENT quarantine at ingress.
    NodeTelemetry::TxKind txKind = v11TxKind(pkt);
    if (v11ControlPlane && v11Fib && rawSender.empty()) {
        // Designate the next hop from the announced routes. The neighbour the
        // Interest just came from is never chosen.
        InterestPacket *ip = dynamic_cast<InterestPacket*>(pkt);
        if (ip && !dynamic_cast<NackPacket*>(pkt)) {
            std::string hop = v11Fib->bestNextHop(ip->getName(), ip->getSenderId());
            if (hop == myNodeName) hop.clear();
            ip->setNextHopId(hop.c_str());
            if (hop.empty()) ++broadcastSent; else ++designatedSent;
        }
    }
    if (NdnPacket *ndnPkt = dynamic_cast<NdnPacket*>(pkt))
        ndnPkt->setSenderId(rawSender.empty() ? myNodeName.c_str() : rawSender.c_str());
    int frameBytes = 0; double airtime = 0.0;
    if (v11Channel || v11Telemetry) {
        frameBytes = v11FrameBytes(pkt);
        pkt->setByteLength(frameBytes);
        airtime = v11Airtime(frameBytes);
    }
    if (v11Telemetry) tele.txFrame(pkt, txKind, simTime());

    bool isBeacon   = (dynamic_cast<BeaconPacket*>(pkt) != nullptr);
    bool isInterest = (dynamic_cast<InterestPacket*>(pkt) != nullptr);
    int delivered = 0;

    // Spatial query instead of a full-network scan: only nodes in the nine grid
    // cells around this transmitter can be within radio range.
    std::vector<const NeighborIndex::Entry *> near;
    near.reserve(32);
    NeighborIndex::instance().query(currentPosition.x, currentPosition.y,
                                    communicationRange, getParentModule(), near);

    for (const NeighborIndex::Entry *e : near) {
        cModule *peer = e->host;
        if (!peer) continue;

        // Every node within range receives every frame, as on a real
        // broadcast channel. What a receiver then does with it (answer, relay,
        // consume or discard) is decided by the receiver, after its monitor
        // has observed the frame.
        (void)isBeacon; (void)isInterest;

        // Physical-plane effect: an active jammer covering this receiver
        // destroys the frame before it is delivered.
        if (JammingMedium::instance().anyActive()) {
            if (uniform(0.0, 1.0) <
                JammingMedium::instance().lossProbabilityAt(e->x, e->y)) {
                // The receiver is not told about the loss: it can only infer it
                // from gaps in the beacon sequence (FeatureExtractor::observeBeacon).
                ++framesLostToJamming;
                continue;
            }
        }

        if (v11Channel) {
            // The frame occupies the channel at every node in range, whether
            // or not that node decodes it.
            const int pid = peer->getId();
            ChannelState &ch = ChannelState::instance();
            double load = ch.cbr(pid, simTime());
            ch.note(pid, simTime(), airtime);
            double ddx = e->x - currentPosition.x, ddy = e->y - currentPosition.y;
            double pOk = ChannelState::pDist(std::sqrt(ddx * ddx + ddy * ddy), communicationRange)
                         * (1.0 - ChannelState::pColl(load));
            // Lemma 2 check: attempts and losses at receivers below the
            // load threshold, where only the distance term applies.
            bool lowLoad = load < 0.3;
            if (lowLoad) ++framesInRangeLowLoad;
            if (uniform(0.0, 1.0) >= pOk) { ++framesLostChannel; if (lowLoad) ++framesLostLowLoad; continue; }
        }
        cModule *peerCtrl = peer->getSubmodule("controller");
        if (!peerCtrl) continue;
        cGate *inGate = peerCtrl->gate("directIn");
        if (!inGate) continue;

        // Per-receiver processing and access jitter of up to 3 ms.
        sendDirect(pkt->dup(), delaySec + uniform(0.0, 0.003), 0, peerCtrl, inGate->getId());
        ++delivered;
    }

    packetsSent += delivered;
    delete pkt;
    EV_DETAIL << "Broadcast NDN frame to " << delivered << " peers" << endl;
}

void VehicleController::processWirelessPacket(cPacket *pkt) {
    // Process packets received from wireless (other vehicles/RSUs)
    EV_INFO << "Received wireless packet: " << pkt->getName() << endl;
    if (selfAttack) selfAttack->onOverheard(pkt);
    if (v11Telemetry) tele.rxFrame(pkt, simTime());
    if (PrefixAnnouncement *ann = dynamic_cast<PrefixAnnouncement*>(pkt)) {
        v11HandleAnnouncement(ann);      // takes ownership
        return;
    }

    // The monitor observes every NDN frame this node receives, once, here,
    // before the node decides whether to lift, relay or discard it.
    if (cModule *fe = getParentModule()->getSubmodule("featureExtractor")) {
        if (auto *obs = dynamic_cast<FeatureExtractor *>(fe)) {
            if (auto *i = dynamic_cast<InterestPacket *>(pkt)) obs->observeInterest(i);
            else if (auto *d = dynamic_cast<DataPacket *>(pkt)) obs->observeData(d);
            else if (auto *n = dynamic_cast<NackPacket *>(pkt)) obs->observeNack(n);
        }
    }

    // ---- Receiver-side defense gate (TRIDENT or a re-implemented baseline) ----
    // The shared trust table decides, per frame, whether this honest receiver
    // lifts it: sampled verification feeds the evidence; quarantine (P3) and
    // trust-weighted admission (P1) drop frames from distrusted senders; the
    // baselines apply rate limiting, permanent blocking, or per-hop verification.
    // A Data frame is solicited if it matches an entry of this node's PIT
    // (its own request, or an Interest it relayed). Unsolicited Data is
    // dropped in every arm, as NFD does by default.
    DataPacket *inData = dynamic_cast<DataPacket*>(pkt);
    bool pitMatch = false, ownRequest = false;
    if (inData) {
        std::string dn = inData->getName();
        ownRequest = pendingInterests.count(dn) > 0;
        if (cModule *ndn = getParentModule()->getSubmodule("ndnNode"))
            if (PIT *pit = dynamic_cast<PIT *>(ndn->getSubmodule("pit")))
                pitMatch = pit->hasEntry(dn);
        pitMatch = pitMatch || ownRequest;
    }
    if (tridentIsolation && !nodeIsAttacker) {
        if (NdnPacket *ndnPkt = dynamic_cast<NdnPacket*>(pkt)) {
            if (!dynamic_cast<BeaconPacket*>(pkt)) {
                GateVerdict v = trustReg->gate(myNodeName, ndnPkt->getSenderId(),
                        inData, false,
                        [this](DataPacket *d) { return isValidData(d); },
                        pitMatch, ownRequest);
                if (v != GateVerdict::ACCEPT) {
                    framesDroppedQuarantine++;
                    delete pkt;
                    return;
                }
            }
        }
    }
    if (inData && !pitMatch) {
        if (v11Telemetry) tele.drop(simTime());
        if (trustReg) trustReg->countUnsolicited();
        delete pkt;
        return;
    }

    // ---- Lift the frame into the real forwarder on the WIRE face (face 1) ----
    // Everything below is genuine NDN: the processor runs PIT/CS/FIB and decides
    // what to do. We only gate WHICH frames are worth lifting so that pure
    // consumers do not act as forwarders (which would re-broadcast and storm).
    if (BeaconPacket *bp = dynamic_cast<BeaconPacket*>(pkt)) {
        // Hand the beacon to the local monitor before discarding it: this is
        // how MI-IDS learns which neighbours exist and where they claim to be.
        if (cModule *fe = getParentModule()->getSubmodule("featureExtractor"))
            if (auto *obs = dynamic_cast<FeatureExtractor *>(fe))
                obs->observeBeacon(bp);
        delete pkt;                 // presence beacon; the FIB is static per role
        return;
    }
    if (dynamic_cast<NackPacket*>(pkt)) {
        delete pkt;                 // a NACK is never relayed or answered
        return;
    }
    if (InterestPacket *oi = dynamic_cast<InterestPacket*>(pkt)) {
        if (v11ControlPlane && myNodeName == oi->getNextHopId()) {
            if (auto *hj = dynamic_cast<NamePrefixHijacking*>(selfAttack))
                if (hj->interceptDesignated(oi)) return;   // consumed by the attack
        }
        if (v11ControlPlane)
            if (auto *ra = dynamic_cast<ReplayAttack*>(selfAttack)) ra->answerInterest(oi);
        // A producer answers overheard Interests. A designated forwarder also
        // lifts them, so that it sits on somebody's forwarding path and a
        // Selective Forwarding attacker has traffic it can choose to drop; the
        // hop-count ceiling is the broadcast-storm guard that the previous
        // producer-only rule provided implicitly.
        // Content Store first, as in NFD: a vehicle holding a fresh copy
        // answers, whatever its role (producers included), after a short
        // suppression timer, and not at all if Data for the name was on the
        // air within the last 10 ms (see DataOnAir.h).
        if (CS *cs = dynamic_cast<CS *>(localCs)) {
            if (cs->contains(oi->getName())) {
                if (dataOnAir.recent(oi->getName(), simTime(), 0.010)) {
                    ++dataOnAir.suppressed;
                    delete pkt;
                    return;
                }
                scheduleCacheAnswer(oi);
                return;           // ownership passed to the pending answer
            }
        }
        if (isContentProducer) {
            send(pkt, wireOutGate);   // routed up to the producer application
            return;
        }
        if (isForwarder && oi->getHopCount() < maxRelayHops) {
            std::string key = std::string(oi->getName()) + "#" +
                              std::to_string(oi->getNonce());
            simtime_t now = simTime();
            // Expire suppression keys in time order (was a full map scan per Interest).
            while (!relaySeenQ.empty() && (now - relaySeenQ.front().first).dbl() > 4.0) {
                auto it = relaySeen.find(relaySeenQ.front().second);
                if (it != relaySeen.end() && it->second == relaySeenQ.front().first) relaySeen.erase(it);
                relaySeenQ.pop_front();
            }
            if (relaySeen.count(key)) {
                // Somebody else already put this Interest on the air; abandon
                // our own pending relay rather than adding a duplicate.
                cancelRelay(key);
                ++relaySuppressed;
                if (v11Telemetry) tele.relaySuppressed(simTime());
                delete pkt;
                return;
            }
            relaySeen[key] = now;
            relaySeenQ.emplace_back(now, key);
            if (v11Telemetry) relayRxTime[key] = now;
            scheduleRelay(oi, key);
            return;      // ownership passed to the deferred relay
        }
        delete pkt;
        return;
    }
    if (dynamic_cast<DataPacket*>(pkt)) {
        // A reply is lifted into the forwarder so that it can satisfy this
        // node's PIT entry and be admitted to the Content Store. Every vehicle
        // issues requests, including those that also produce content, so a
        // producer must process replies as well. Discarding them at producers,
        // as the earlier model did, meant a producer could never satisfy its
        // own Interests and the Interest Satisfaction Ratio was unmeasurable
        // for that share of the fleet.
        dataOnAir.mark(static_cast<DataPacket *>(pkt)->getName(), simTime());
        suppressCacheAnswer(static_cast<DataPacket *>(pkt)->getName());
        send(pkt, wireOutGate);
        return;
    }
    delete pkt;
}

void VehicleController::injectRaw(cPacket *pkt, const std::string &spoofedSender) {
    // Direct transmission on the medium, bypassing the local forwarder. Used by
    // attacks that forge link-layer identities (Sybil) or that must not leave
    // PIT state behind (cache probes). The transmission is subject to the same
    // range limit and jamming loss as any other frame.
    Enter_Method_Silent("injectRaw");
    take(pkt);
    rawSender = spoofedSender;
    deliverToNeighbors(pkt, 0.001);
    rawSender.clear();
}

void VehicleController::finish() {
    v11Finish();
    recordScalar("totalRequests", requestCounter);
    recordScalar("createdAt", createdAt);
    recordScalar("removedAt", simTime());   // departure, or the end of the run
    recordScalar("packetsSent", packetsSent);
    recordScalar("framesLostToJamming", framesLostToJamming);
    recordScalar("packetsReceived", packetsReceived);

    // TRIDENT consumer-side resilience accounting.
    recordScalar("interestsIssued", interestsIssued);
    recordScalar("interestsSatisfied", interestsSatisfied);
    recordScalar("interestsExpired", interestsExpired);
    recordScalar("framesDroppedQuarantine", framesDroppedQuarantine);
    recordScalar("producerAnswers", producerAnswers);   // Data replies this node served
    recordScalar("poisonedDeliveries", poisonedDeliveries);
    recordScalar("poisonedFromCache", poisonedFromCache);
    recordScalar("issuedInCell", issuedInCell);
    recordScalar("satisfiedInCell", satisfiedInCell);
    recordScalar("issuedOutCell", issuedOutCell);
    recordScalar("satisfiedOutCell", satisfiedOutCell);
    recordScalar("staleDeliveries", staleDeliveries);
    recordScalar("replayedDeliveries", replayedDeliveries);
    recordScalar("safetyIssued", safetyIssued);
    recordScalar("safetySatisfied", safetySatisfied);
    recordScalar("safetyViaProducer", safetyViaProducer);
    recordScalar("safetyViaCache", safetyViaCache);
    recordScalar("safetyViaRelay", safetyViaRelay);
    recordScalar("safetyLatencySum", safetyLatencySum);
    long outstanding = 0;
    for (auto &kv : pendingInterests) if (kv.second.counted) ++outstanding;
    recordScalar("interestsOutstanding", outstanding);   // issued but unresolved at the end
    recordScalar("relayedInterests", relayedInterests);
    recordScalar("relaySuppressed", relaySuppressed);
    recordScalar("relayCancelled", relayCancelled);
    recordScalar("cacheAnswersSent", cacheAnswersSent);
    recordScalar("cacheAnswersSuppressed", cacheAnswersSuppressed);
    recordScalar("dataOnAirSuppressed", dataOnAir.suppressed);
    double isr = (interestsIssued > 0) ? (double)interestsSatisfied / interestsIssued : 0.0;
    recordScalar("interestSatisfactionRatio", isr);

    EV_INFO << "Vehicle Controller finishing (ISR=" << isr << ")" << endl;
}

// An Interest is satisfied only by Data that is signed, carries a non-empty
// signature, and reports a usable trust score. Poisoned / forged Data (which the
// attack modules emit with a blanked signature) therefore never counts as a
// satisfaction, so the resilience curve reflects GENUINE content delivery.
bool VehicleController::isValidData(DataPacket *d) const {
    if (!d) return false;
    if (!d->isSigned()) return false;
    std::string sig = d->getSignature();
    std::string signer = d->getSignerId();
    if (sig.empty()) return false;
    if (d->getTrustScore() < 0.5) return false;
    // Content authenticity: a legitimate /safety reply is signed by an RSU
    // producer with that RSU's key (signature == "SIG_<signerId>"). A poisoner
    // either self-signs (signerId is a vehicle), blanks/forges the signature
    // (ContentPoisoning, SignatureForgery), or impersonates an RSU without the
    // matching key (ProducerImpersonation): all fail one of these checks, so
    // bogus content never counts as a satisfaction.
    if (signer.empty()) return false;
    if (validDataRequiresRsuSigner && signer.rfind("RSU", 0) != 0)
        return false;                                       // must be an RSU producer
    if (sig != std::string("SIG_") + signer) return false;  // authentic RSU signature
    return true;
}

// Expire Interests that were never satisfied within their lifetime.
void VehicleController::sweepPendingInterests() {
    simtime_t now = simTime();
    auto it = pendingInterests.begin();
    while (it != pendingInterests.end()) {
        if (now >= it->second.expiry) {
            if (it->second.counted) interestsExpired++;
            if (v11Telemetry) tele.ownExpired(simTime());
            it = pendingInterests.erase(it);
        } else {
            ++it;
        }
    }
}

void VehicleController::sendBeacon() {
    BeaconPacket *beacon = new BeaconPacket();
    beacon->setVehicleId(vehicleId.c_str());
    beacon->setIsProducer(isContentProducer);
    beacon->setIsRelay(isForwarder);
    beacon->setSeq(beaconSeq++);
    beacon->setTimestamp(simTime());

    // ---- TrustNet: stamp the REPORTED position into the beacon ----
    // True kinematics come from SUMO via the mobility module (currentPosition is
    // refreshed every 0.1 s by updateMobilityState()).
    double trueX = currentPosition.x;
    double trueY = currentPosition.y;
    double trueSpd = currentSpeed;
    double repX = trueX, repY = trueY;

    if (!isPosAttacker) {
        // Benign: report the true position with small GPS noise (~N(0, 0.5 m)).
        repX = trueX + normal(0.0, 0.5);
        repY = trueY + normal(0.0, 0.5);
    } else {
        // posStealth in {1.0 full, 0.5 stealthy} scales the falsification so the
        // dataset contains hard, half-strength attackers as well as blatant ones.
        double s = posStealth;
        switch (posAttackType) {
            case 1: // Constant Position: report a fixed point (blended for stealth)
                if (!hasReported) { fixedReportX = trueX; fixedReportY = trueY; }
                repX = s * fixedReportX + (1.0 - s) * trueX;
                repY = s * fixedReportY + (1.0 - s) * trueY;
                break;
            case 2: // Constant Offset: true position shifted by a fixed bias
                repX = trueX + s * offsetReportX; repY = trueY + s * offsetReportY;
                break;
            case 4: // Random Position: uniform ghost within a ~1.8 km box
                repX = trueX + s * uniform(-900.0, 900.0);
                repY = trueY + s * uniform(-900.0, 900.0);
                break;
            case 8: // Random Offset: per-beacon jitter in [-12,12] m
                repX = trueX + s * uniform(-12.0, 12.0);
                repY = trueY + s * uniform(-12.0, 12.0);
                break;
            case 16: // Eventual Stop: truthful until stopReportTime, then freeze
                if (!stopFrozen && simTime().dbl() >= stopReportTime) {
                    stopFrozen = true; stopFrozenX = trueX; stopFrozenY = trueY;
                }
                if (stopFrozen) {
                    repX = s * stopFrozenX + (1.0 - s) * trueX;
                    repY = s * stopFrozenY + (1.0 - s) * trueY;
                } else { repX = trueX; repY = trueY; }
                break;
            default:
                repX = trueX; repY = trueY; break;
        }
    }

    beacon->setLatitude(repX);
    beacon->setLongitude(repY);
    beacon->setSpeed(trueSpd);
    beacon->setHeading(currentHeading);

    lastReportedX = repX; lastReportedY = repY; lastReportedSpeed = trueSpd;
    hasReported = true;

    // Broadcast the beacon to neighbours in range. Sending it into the local
    // forwarder instead (as the published code did) made it hit the "unknown
    // packet type" branch of NDNProcessor and be dropped, so beacons never
    // reached anyone and no node could enumerate its neighbourhood.
    deliverToNeighbors(beacon, 0.0);
}

void VehicleController::buildZipfCdf() {
    // Zipf popularity over the shared catalogue. Precomputed once per node so
    // that drawing a name is O(log N) rather than O(N).
    zipfCdf.clear();
    if (catalogSize <= 0) return;
    zipfCdf.reserve(catalogSize);
    double norm = 0.0;
    for (int k = 1; k <= catalogSize; ++k) norm += 1.0 / std::pow((double)k, catalogZipfAlpha);
    double acc = 0.0;
    for (int k = 1; k <= catalogSize; ++k) {
        acc += (1.0 / std::pow((double)k, catalogZipfAlpha)) / norm;
        zipfCdf.push_back(acc);
    }
}

int VehicleController::drawCatalogItem() {
    if (zipfCdf.empty()) return 0;
    double u = uniform(0.0, 1.0);
    auto it = std::lower_bound(zipfCdf.begin(), zipfCdf.end(), u);
    int idx = (int)std::distance(zipfCdf.begin(), it);
    return std::min(idx, catalogSize - 1);
}

void VehicleController::sendRequest() {
    // Two kinds of demand coexist, which is what makes the caching plane
    // measurable. Most requests target a shared, Zipf-popular catalogue, so
    // repeat interest in the same names is common and a Content Store can serve
    // them; the remainder are genuinely one-off safety events with globally
    // unique names, which keep the Interest Satisfaction Ratio honest because
    // they can never be answered from cache.
    std::string name;
    if (uniform(0.0, 1.0) < uniqueNameFraction || zipfCdf.empty()) {
        name = "/safety/accident/" + myNodeName + "/" +
               std::to_string(requestCounter);
    }
    else {
        static const char *prefixes[3] = {"/traffic", "/info", "/content"};
        int item = drawCatalogItem();
        name = std::string(prefixes[item % 3]) + "/item/" + std::to_string(item);
    }

    // A name that is still pending is not requested again: the forwarder
    // would aggregate it without transmitting, and the consumer would count
    // two requests for at most one reply.
    if (pendingInterests.count(name)) return;

    InterestPacket *interest = new InterestPacket();
    interest->setName(name.c_str());
    interest->setNonce(intuniform(0, INT_MAX));
    interest->setInterestLifetime(4.0);
    interest->setTimestamp(simTime());
    interest->setHopCount(0);
    
    requestCounter++;

    // Consumer accounting: register the outstanding request so its eventual
    // (valid) satisfaction can be measured. Satisfaction is decided by the
    // forwarder delivering Data up to this app face (see processNDNPacket).
    PendingInterest pi;
    pi.issued = simTime();
    pi.expiry = simTime() + 4.0;   // matches interestLifetime
    pi.counted = (simTime() >= metricsStart);
    {
        // Is an RSU within one hop at issue time? Splits the service into
        // single-hop requests and requests that must travel over relays.
        std::vector<const NeighborIndex::Entry *> near;
        NeighborIndex::instance().query(currentPosition.x, currentPosition.y,
                                        communicationRange, getParentModule(), near);
        for (const NeighborIndex::Entry *e : near) if (e->isRsu) { pi.inCell = true; break; }
    }
    pendingInterests[name] = pi;
    if (v11Telemetry) tele.ownIssued(simTime());
    if (pi.counted) {
        if (pi.inCell) issuedInCell++; else issuedOutCell++;
        interestsIssued++;
        if (name.rfind("/safety", 0) == 0) safetyIssued++;
    }
    // A relay must not relay echoes of its own Interest.
    if (isForwarder) {
        std::string key = name + "#" + std::to_string(interest->getNonce());
        relaySeen[key] = simTime();
        relaySeenQ.emplace_back(simTime(), key);
    }

    // Inject the Interest into the local forwarder on the APPLICATION face.
    // The forwarder records the PIT entry (incoming face = app) and, because a
    // consumer's FIB routes /safety to the WIRE face, dispatches it onto the
    // medium via wireIn -> deliverToNeighbors(). No hand-rolled broadcast.
    sendToNDN(interest);

    EV_INFO << "Vehicle consumer issued Interest: " << name << endl;
}


void VehicleController::scheduleRelay(InterestPacket *oi, const std::string &key) {
    cMessage *t = new cMessage("relayTimer");
    t->setContextPointer(new std::string(key));
    DeferredRelay dr{t, oi};
    pendingRelays[key] = dr;
    double defer = uniform(relayDeferMin, relayDeferMax);
    if (v11ControlPlane) {
        // The designated next hop relays almost at once; every other
        // forwarder is a backup that waits longer and cancels when it
        // overhears the relay.
        const char *hop = oi->getNextHopId();
        if (hop && *hop) {
            if (myNodeName == hop) { defer = uniform(0.0005, 0.002); ++designatedRelayed; }
            else defer += uniform(0.030, 0.050);
        }
    }
    // A gray hole rushes: it relays first so that honest relays cancel.
    if (auto *sf = dynamic_cast<SelectiveForwarding*>(selfAttack)) {
        double rush = sf->rushDeferral();
        if (rush > 0) defer = uniform(0, rush);
    }
    scheduleAt(simTime() + defer, t);
}

void VehicleController::cancelRelay(const std::string &key) {
    auto it = pendingRelays.find(key);
    if (it == pendingRelays.end()) return;
    cancelAndDelete(it->second.timer);
    delete it->second.pkt;
    pendingRelays.erase(it);
    ++relayCancelled;
}

void VehicleController::fireRelay(cMessage *timer) {
    auto *keyp = static_cast<std::string *>(timer->getContextPointer());
    std::string key = keyp ? *keyp : std::string();
    delete keyp;
    auto it = pendingRelays.find(key);
    if (it == pendingRelays.end()) { delete timer; return; }
    InterestPacket *pkt = it->second.pkt;
    pendingRelays.erase(it);
    delete timer;
    ++relayedInterests;
    if (v11Telemetry) {
        auto rt = relayRxTime.find(key);
        if (rt != relayRxTime.end()) {
            tele.relayDelay((simTime() - rt->second).dbl(), simTime());
            relayRxTime.erase(rt);
        }
        if (relayRxTime.size() > 4096) relayRxTime.clear();
    }
    send(pkt, wireOutGate);
}

void VehicleController::scheduleCacheAnswer(InterestPacket *oi) {
    std::string name = oi->getName();
    if (pendingCacheAnswers.count(name)) { delete oi; return; }   // one answer per name
    cMessage *t = new cMessage("cacheAnswerTimer");
    t->setContextPointer(nullptr);
    pendingCacheAnswers[name] = CacheAnswer{t, oi};
    t->setKind(0);
    t->setName("cacheAnswerTimer");
    // keep the name with the timer so that fireCacheAnswer can find the entry
    t->addPar("name").setStringValue(name.c_str());
    scheduleAt(simTime() + uniform(0, cacheAnswerDeferMax), t);
}

void VehicleController::fireCacheAnswer(cMessage *timer) {
    std::string name = timer->par("name").stringValue();
    auto it = pendingCacheAnswers.find(name);
    if (it == pendingCacheAnswers.end() || it->second.timer != timer) { delete timer; return; }
    InterestPacket *pkt = it->second.pkt;
    pendingCacheAnswers.erase(it);
    delete timer;
    ++cacheAnswersSent;
    send(pkt, wireOutGate);   // the forwarder answers from its Content Store
}

void VehicleController::suppressCacheAnswer(const std::string &name) {
    auto it = pendingCacheAnswers.find(name);
    if (it == pendingCacheAnswers.end()) return;
    cancelAndDelete(it->second.timer);
    delete it->second.pkt;
    pendingCacheAnswers.erase(it);
    ++cacheAnswersSuppressed;
}

void VehicleController::sendToNDN(cPacket *pkt) {
    send(pkt, ndnOutGate);
}

void VehicleController::sendToLowerLayer(cPacket *pkt) {
    send(pkt, lowerLayerOutGate);
    packetsSent++;
}

} // namespace veremivndn
//
// VeReMiVNDN - Enhanced VEINS Mobility Functions Implementation
// Advanced mobility integration for VehicleController
//
// NOTE: This file should be appended to VehicleController.cc or included
//

#include "VehicleController.h"
#include <cmath>

namespace veremivndn {

// ========================================
// MOBILITY INITIALIZATION AND STATE UPDATE
// ========================================

void VehicleController::initializeMobility() {
    // Get mobility module from parent — support both TraCIMobility (VndnVehicle)
    // and VeinsInetMobility (VndnNRVehicle)
    cModule *parent = getParentModule();
    cModule *mobilityMod = parent->getSubmodule("mobility");
    if (!mobilityMod) {
        EV_WARN << "Mobility module not found!" << endl;
        return;
    }

    mobility = dynamic_cast<TraCIMobility*>(mobilityMod);

    if (mobility) {
        // Full TraCIMobility — get TraCI command interface
        traci = mobility->getCommandInterface();
        traciVehicle = mobility->getVehicleCommandInterface();
        updateMobilityState();
        EV_INFO << "VEINS TraCIMobility initialized for " << vehicleId << endl;
    } else {
        // VeinsInetMobility or other INET mobility — no TraCI command interface
        // Position updates still work via IMobility interface
        EV_INFO << "INET mobility initialized for " << vehicleId
                << " (TraCI commands not available)" << endl;
    }
}

void VehicleController::updateMobilityState() {
    if (!mobility) return;

    // Live position straight from the mobility module (TraCI does not update the
    // NED x/y params, and getPositionAt() can read back the origin). This is the
    // authoritative coordinate used by the broadcast data plane.
    currentPosition = mobility->getPositionAt(simTime());
    currentSpeed = mobility->getSpeed();
    currentHeading = mobility->getHeading().getRad();
    currentRoadId = mobility->getRoadId();

    // Lane id and index were fetched here by two synchronous TraCI round trips
    // per vehicle every 100 ms, but nothing reads them; removed for run time.

    emit(positionUpdateSignal, currentSpeed);
}

// ========================================
// POSITION AND MOVEMENT
// ========================================

Coord VehicleController::getPosition() {
    if (mobility) {
        return mobility->getPositionAt(simTime());
    }
    return Coord(0, 0, 0);
}

double VehicleController::getSpeed() {
    if (mobility) {
        return mobility->getSpeed();
    }
    return 0.0;
}

double VehicleController::getHeading() {
    if (mobility) {
        return mobility->getHeading().getRad();
    }
    return 0.0;
}

double VehicleController::getAcceleration() {
    if (traciVehicle) {
        return traciVehicle->getAcceleration();
    }
    return 0.0;
}

void VehicleController::setSpeed(double speed) {
    if (traciVehicle) {
        traciVehicle->setSpeed(speed);
        emit(speedChangeSignal, speed);
        EV_DEBUG << vehicleId << " speed set to " << speed << " m/s" << endl;
    }
}

void VehicleController::setMaxSpeed(double maxSpeed) {
    if (traciVehicle) {
        traciVehicle->setMaxSpeed(maxSpeed);
        EV_DEBUG << vehicleId << " max speed set to " << maxSpeed << " m/s" << endl;
    }
}

// ========================================
// ROAD AND LANE INFORMATION
// ========================================

std::string VehicleController::getRoadId() {
    if (mobility) {
        return mobility->getRoadId();
    }
    return "";
}

std::string VehicleController::getLaneId() {
    if (traciVehicle) {
        return traciVehicle->getLaneId();
    }
    return "";
}

int VehicleController::getLaneIndex() {
    if (traciVehicle) {
        return traciVehicle->getLaneIndex();
    }
    return 0;
}

int VehicleController::getNumberOfLanes() {
    if (traciVehicle) {
        std::string edgeId = mobility->getRoadId();
        // Query SUMO for number of lanes on this edge
        return 2; // Default - would query TraCI in full implementation
    }
    return 1;
}

double VehicleController::getLanePosition() {
    if (traciVehicle) {
        return traciVehicle->getLanePosition();
    }
    return 0.0;
}

// ========================================
// LANE CHANGE OPERATIONS
// ========================================

void VehicleController::changeLane(int direction) {
    if (!traciVehicle) return;

    int currentLane = getLaneIndex();
    int targetLane = currentLane + direction;

    if (targetLane >= 0 && targetLane < getNumberOfLanes()) {
        // TODO: changeLane() method not available in current Veins version
        // traciVehicle->changeLane(targetLane, 3.0); // Duration: 3 seconds
        emit(laneChangeSignal, (long)targetLane);
        EV_WARN << vehicleId << " lane change requested but API not available in current Veins version" << endl;
    }
}

bool VehicleController::canChangeLaneRight() {
    int currentLane = getLaneIndex();
    return currentLane > 0;
}

bool VehicleController::canChangeLaneLeft() {
    int currentLane = getLaneIndex();
    return currentLane < (getNumberOfLanes() - 1);
}

void VehicleController::setLaneChangeMode(int mode) {
    if (traciVehicle) {
        // TODO: setLaneChangeMode() method not available in current Veins version
        // traciVehicle->setLaneChangeMode(mode);
        EV_WARN << vehicleId << " setLaneChangeMode requested but API not available in current Veins version" << endl;
    }
}

// ========================================
// ROUTE MANIPULATION
// ========================================

std::list<std::string> VehicleController::getPlannedRoute() {
    if (traciVehicle) {
        return traciVehicle->getPlannedRoadIds();
    }
    return std::list<std::string>();
}

void VehicleController::changeRoute(const std::list<std::string> &edges) {
    if (traciVehicle && edges.size() > 0) {
        // Current Veins API only supports single road changeRoute
        // Convert list to single road (use first edge)
        std::string firstEdge = *edges.begin();
        traciVehicle->changeRoute(firstEdge, simTime());
        EV_INFO << vehicleId << " changed route to edge: " << firstEdge << endl;
    }
}

void VehicleController::rerouteToDestination(const std::string &dest) {
    if (traciVehicle) {
        // Get current edge
        std::string currentEdge = getRoadId();
        // Request rerouting from TraCI
        traciVehicle->changeTarget(dest);
        EV_INFO << vehicleId << " rerouting to " << dest << endl;
    }
}

std::string VehicleController::getRouteId() {
    if (mobility) {
        return mobility->getExternalId(); // Vehicle ID can be used as route identifier
    }
    return "";
}

// ========================================
// TRAFFIC LIGHT INTERACTION
// ========================================

std::string VehicleController::getNextTrafficLight() {
    if (traciVehicle) {
        // Query next traffic light from TraCI (returns vector of tuples)
        auto tlsList = traciVehicle->getNextTls();
        if (!tlsList.empty()) {
            // Extract first traffic light ID from tuple<string, int, double, char>
            return std::get<0>(tlsList.front());
        }
    }
    return "";
}

double VehicleController::getDistanceToTrafficLight() {
    if (traciVehicle) {
        // TODO: getNextTLSInfo() not available in current Veins version
        // Return a default value for now
        return 100.0; // Default distance
    }
    return -1.0;
}

std::string VehicleController::getTrafficLightState() {
    std::string tlId = getNextTrafficLight();
    if (!tlId.empty() && traci) {
        // Query traffic light state
        // return traci->trafficlight(tlId).getState();
        return "green"; // Placeholder
    }
    return "unknown";
}

void VehicleController::requestTrafficLightPriority() {
    // Emergency vehicle priority request
    std::string tlId = getNextTrafficLight();
    if (!tlId.empty()) {
        EV_INFO << vehicleId << " requesting priority at TL " << tlId << endl;
        // Would send priority request via TraCI
    }
}

// ========================================
// VEHICLE CONTROL
// ========================================

void VehicleController::slowDown(double speed, double duration) {
    if (traciVehicle) {
        traciVehicle->slowDown(speed, (int)(duration * 1000)); // Convert to ms
        EV_INFO << vehicleId << " slowing down to " << speed
                << " m/s for " << duration << " seconds" << endl;
    }
}

void VehicleController::changeTarget(const std::string &edge) {
    if (traciVehicle) {
        traciVehicle->changeTarget(edge);
        EV_INFO << vehicleId << " changing target to edge " << edge << endl;
    }
}

void VehicleController::stopVehicle() {
    if (traciVehicle) {
        setSpeed(0.0);
        EV_INFO << vehicleId << " stopped" << endl;
    }
}

void VehicleController::resumeVehicle() {
    if (traciVehicle) {
        double maxSpeed = traciVehicle->getMaxSpeed();
        setSpeed(maxSpeed);
        EV_INFO << vehicleId << " resumed" << endl;
    }
}

// ========================================
// ENVIRONMENT SENSING
// ========================================

double VehicleController::getDistanceToRoadEnd() {
    if (traciVehicle) {
        std::string roadId = getRoadId();
        double lanePos = getLanePosition();
        // Calculate distance to end of current road
        // Would query road length from TraCI
        return 1000.0; // Placeholder
    }
    return -1.0;
}

std::string VehicleController::getNextEdge() {
    auto route = getPlannedRoute();
    if (route.size() > 1) {
        auto it = route.begin();
        it++; // Move to next edge
        return *it;
    }
    return "";
}

std::list<std::string> VehicleController::getAdjacentVehicles() {
    // Query adjacent vehicles from SUMO
    // This would use TraCI to get vehicles on adjacent lanes
    std::list<std::string> adjacent;
    // Placeholder
    return adjacent;
}

// ========================================
// NEIGHBOR DISCOVERY AND MANAGEMENT
// ========================================

void VehicleController::discoverNeighbors() {
    // This would be called when receiving beacons from other vehicles
    // The actual discovery happens through beacon exchange
    // Here we just maintain the neighbor list
}

void VehicleController::updateNeighborInfo(const std::string &neighId, const Coord &pos,
                                          double speed, double heading, bool isProvider) {
    NeighborInfo &info = neighbors[neighId];
    info.vehicleId = neighId;
    info.position = pos;
    info.speed = speed;
    info.heading = heading;
    info.lastUpdate = simTime();
    info.distance = distanceToPosition(pos);
    info.isContentProvider = isProvider;

    emit(neighborDiscoveredSignal, 1L);

    EV_DEBUG << vehicleId << " updated neighbor " << neighId
             << " at distance " << info.distance << " m" << endl;
}

std::vector<std::string> VehicleController::getNearbyVehicles(double range) {
    std::vector<std::string> nearby;

    for (const auto &pair : neighbors) {
        if (pair.second.distance <= range) {
            nearby.push_back(pair.first);
        }
    }

    return nearby;
}

NeighborInfo* VehicleController::getClosestNeighbor() {
    NeighborInfo *closest = nullptr;
    double minDist = std::numeric_limits<double>::max();

    for (auto &pair : neighbors) {
        if (pair.second.distance < minDist) {
            minDist = pair.second.distance;
            closest = &pair.second;
        }
    }

    return closest;
}

void VehicleController::cleanupStaleNeighbors() {
    simtime_t now = simTime();
    double timeout = 5.0; // 5 seconds timeout

    auto it = neighbors.begin();
    while (it != neighbors.end()) {
        if ((now - it->second.lastUpdate).dbl() > timeout) {
            EV_DEBUG << vehicleId << " removing stale neighbor " << it->first << endl;
            it = neighbors.erase(it);
        } else {
            ++it;
        }
    }
}

// ========================================
// MOBILITY-AWARE NDN OPERATIONS
// ========================================

void VehicleController::forwardToNearestNeighbor(cPacket *pkt) {
    NeighborInfo *nearest = getClosestNeighbor();

    if (nearest) {
        EV_INFO << vehicleId << " forwarding to nearest neighbor "
                << nearest->vehicleId << " at " << nearest->distance << " m" << endl;
        sendToLowerLayer(pkt);
    } else {
        EV_WARN << vehicleId << " no neighbors available for forwarding" << endl;
        delete pkt;
    }
}

void VehicleController::geographicForwarding(cPacket *pkt, const Coord &destination) {
    // Geographic forwarding: select neighbor closest to destination

    double myDist = distanceToPosition(destination);
    std::string bestNeighbor = "";
    double bestDist = myDist;

    for (const auto &pair : neighbors) {
        Coord neighPos = pair.second.position;
        double neighDist = destination.distance(neighPos);

        if (neighDist < bestDist) {
            bestDist = neighDist;
            bestNeighbor = pair.first;
        }
    }

    if (!bestNeighbor.empty()) {
        EV_INFO << vehicleId << " geographic forwarding to " << bestNeighbor
                << " (dist to dest: " << bestDist << " m)" << endl;
        sendToLowerLayer(pkt);
    } else {
        EV_INFO << vehicleId << " is closest to destination, delivering locally" << endl;
        sendToNDN(pkt);
    }
}

std::string VehicleController::selectNextHopByMobility(const std::string &targetName) {
    // Select next hop based on mobility metrics:
    // - Moving in same direction
    // - Higher relative speed (for catching up)
    // - Stable connection (low relative velocity)

    std::string bestHop = "";
    double bestScore = -1.0;

    for (const auto &pair : neighbors) {
        double score = 0.0;

        // Factor 1: Distance (closer is better)
        double distScore = 1.0 / (1.0 + pair.second.distance / 100.0);
        score += distScore * 0.3;

        // Factor 2: Heading similarity (same direction is better)
        double headingDiff = std::abs(pair.second.heading - currentHeading);
        double headingScore = 1.0 - (headingDiff / M_PI);
        score += headingScore * 0.3;

        // Factor 3: Relative speed (moderate relative speed is better)
        double relSpeed = std::abs(pair.second.speed - currentSpeed);
        double speedScore = 1.0 / (1.0 + relSpeed / 10.0);
        score += speedScore * 0.2;

        // Factor 4: Content provider preference
        if (pair.second.isContentProvider) {
            score += 0.2;
        }

        if (score > bestScore) {
            bestScore = score;
            bestHop = pair.first;
        }
    }

    return bestHop;
}

// ========================================
// DISTANCE CALCULATIONS
// ========================================

double VehicleController::distanceToVehicle(const std::string &vehicleId) {
    auto it = neighbors.find(vehicleId);
    if (it != neighbors.end()) {
        return it->second.distance;
    }
    return -1.0;
}

double VehicleController::distanceToPosition(const Coord &pos) {
    return currentPosition.distance(pos);
}

bool VehicleController::isWithinRange(const Coord &pos, double range) {
    return distanceToPosition(pos) <= range;
}

} // namespace veremivndn


// ===========================================================================
// VeReMiVNDN v1.1
// ===========================================================================
namespace veremivndn {

void VehicleController::v11Init() {
    v11ControlPlane = par("v11ControlPlane").boolValue();
    v11Channel = (std::string(par("channelModel").stringValue()) == "loadaware");
    answerUnknownNames = par("answerUnknownNames").boolValue();
    advInterval = par("advInterval").doubleValue();
    advLifetime = par("advLifetime").doubleValue();
    advTtl = par("advTtl");
    nodeManifestPath = par("nodeManifestFile").stdstringValue();
    cModule *nn = getParentModule()->getSubmodule("ndnNode");
    v11Fib = nn ? dynamic_cast<FIB *>(nn->getSubmodule("fib")) : nullptr;
    std::string view = par("nodeViewFile").stdstringValue();
    v11Telemetry = !view.empty();
    if (v11Telemetry) {
        PIT *pit = nn ? dynamic_cast<PIT *>(nn->getSubmodule("pit")) : nullptr;
        CS *cs = nn ? dynamic_cast<CS *>(nn->getSubmodule("cs")) : nullptr;
        tele.init(myNodeName, simTime(), pit, cs, v11Fib);
        nodeViewFile = RunFiles::instance().open(view,
            "timestamp,nodeId,role,entryTime,timeSinceEntry," + NodeTelemetry::header() +
            ",isAttackerNode,isAttack,attackType,attackIntensity,attackersInRange,attackTypesInRange\n");
        teleTimer = new cMessage("v11TeleTimer");
        // Rows are written on whole seconds so that the same vehicle is
        // sampled at the same instants in every run that shares its trace.
        scheduleAt(std::floor(simTime().dbl()) + 1.0, teleTimer);
    }
    if (v11ControlPlane && isContentProducer) {
        advTimer = new cMessage("v11AdvTimer");
        scheduleAt(simTime() + uniform(0.1, advInterval), advTimer);
    }
}

NodeTelemetry::TxKind VehicleController::v11TxKind(cPacket *pkt) {
    if (dynamic_cast<PrefixAnnouncement*>(pkt)) return NodeTelemetry::TX_ANN;
    if (dynamic_cast<DataPacket*>(pkt)) return NodeTelemetry::TX_DATA;
    if (dynamic_cast<NackPacket*>(pkt)) return NodeTelemetry::TX_OTHER;
    if (InterestPacket *i = dynamic_cast<InterestPacket*>(pkt)) {
        const char *prev = i->getSenderId();
        return (prev && *prev) ? NodeTelemetry::TX_RELAY_INTEREST : NodeTelemetry::TX_OWN_INTEREST;
    }
    return NodeTelemetry::TX_OTHER;
}

// A producer announces the prefixes it serves. RSU-only prefixes are left to
// the roadside units.
void VehicleController::v11SendAnnouncement() {
    std::string rsuOnly;
    if (v11Fib) rsuOnly = "," + std::string(v11Fib->par("rsuOnlyPrefixes").stringValue()) + ",";
    static const char *served[] = {"/traffic", "/info", "/content", "/emergency", "/location"};
    std::string list;
    for (const char *pfx : served) {
        if (rsuOnly.find("," + std::string(pfx) + ",") != std::string::npos) continue;
        if (!list.empty()) list += ",";
        list += pfx;
    }
    if (list.empty()) return;
    PrefixAnnouncement *a = new PrefixAnnouncement("PrefixAnnouncement");
    a->setName(list.c_str());
    a->setPrefixList(list.c_str());
    a->setOriginId(myNodeName.c_str());
    a->setSeq(advSeq++);
    a->setCost(0);
    a->setTtl(advTtl);
    a->setRouteLifetime(advLifetime);
    a->setIsSigned(true);
    a->setSignature(("SIG_" + myNodeName).c_str());
    a->setTimestamp(simTime());
    ++annOriginated;
    deliverToNeighbors(a, 0.001);
}

void VehicleController::v11HandleAnnouncement(PrefixAnnouncement *a) {
    ++annHeard;
    if (!v11ControlPlane || !v11Fib) { delete a; return; }
    std::string origin = a->getOriginId();
    std::string sender = a->getSenderId();
    if (origin == myNodeName || sender == myNodeName || sender.empty()) { delete a; return; }
    // Learn a route through the transmitter for every announced prefix.
    std::string list = a->getPrefixList();
    size_t start = 0;
    while (start <= list.size()) {
        size_t comma = list.find(',', start);
        std::string pfx = list.substr(start, comma == std::string::npos ? std::string::npos
                                                                        : comma - start);
        if (!pfx.empty())
            v11Fib->learnRoute(pfx, sender, a->getCost() + 1, origin, a->getSeq(),
                               a->getRouteLifetime());
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    // A forwarder re-advertises each (origin, seq) once, while hops remain.
    simtime_t now = simTime();
    while (!advSeenQ.empty() && (now - advSeenQ.front().first).dbl() > 10.0) {
        auto it = advSeen.find(advSeenQ.front().second);
        if (it != advSeen.end() && it->second == advSeenQ.front().first) advSeen.erase(it);
        advSeenQ.pop_front();
    }
    std::string key = origin + "#" + std::to_string(a->getSeq()) + "#" + list;
    bool fresh = advSeen.emplace(key, now).second;
    if (fresh) advSeenQ.emplace_back(now, key);
    if (fresh && isForwarder && a->getTtl() > 1) {
        PrefixAnnouncement *r = a->dup();
        r->setCost(a->getCost() + 1);
        r->setTtl(a->getTtl() - 1);
        cMessage *t = new cMessage("readvTimer");
        t->setContextPointer(r);
        take(r);
        scheduleAt(now + uniform(0.002, 0.050), t);
    }
    delete a;
}

int VehicleController::v11AttackersInRange(std::string &types) {
    AttackRegistry &reg = AttackRegistry::instance();
    if (!reg.any()) return 0;
    std::vector<const NeighborIndex::Entry *> near;
    NeighborIndex::instance().query(currentPosition.x, currentPosition.y,
                                    communicationRange, getParentModule(), near);
    int n = 0;
    std::set<std::string> seen;
    for (const NeighborIndex::Entry *e : near) {
        if (!e->host) continue;
        if (const std::string *t = reg.activeType(e->host->getId())) { ++n; seen.insert(*t); }
    }
    for (const std::string &t : seen) { if (!types.empty()) types += "|"; types += t; }
    return n;
}

void VehicleController::v11WriteRow() {
    simtime_t now = simTime();
    tele.tick(now);
    if (!nodeViewFile || now < par("nodeViewStart").doubleValue()) return;
    double accel = 0.0;
    if (v11PrevSpeedT >= SIMTIME_ZERO && now > v11PrevSpeedT)
        accel = (currentSpeed - v11PrevSpeed) / (now - v11PrevSpeedT).dbl();
    v11PrevSpeed = currentSpeed; v11PrevSpeedT = now;
    const char *role = isContentProducer ? "producer" : (isForwarder ? "forwarder" : "consumer");
    std::fprintf(nodeViewFile, "%.1f,%d,%s,%.1f,%.1f,", now.dbl(),
                 getParentModule()->getIndex(), role, createdAt.dbl(), (now - createdAt).dbl());
    tele.writeFeatures(nodeViewFile, now, currentSpeed, accel, currentHeading,
                       currentPosition.x, currentPosition.y,
                       ChannelState::instance().cbr(getParentModule()->getId(), now));
    bool active = selfAttack && selfAttack->isAttackActive();
    std::string types;
    int inRange = v11AttackersInRange(types);
    std::fprintf(nodeViewFile, ",%d,%d,%s,%.2f,%d,%s\n",
                 nodeIsAttacker ? 1 : 0, active ? 1 : 0,
                 active ? selfAttack->getAttackType().c_str() : "Benign",
                 active ? selfAttack->getIntensity() : 0.0,
                 inRange, types.empty() ? "None" : types.c_str());
    ++teleRows;
}

void VehicleController::v11Finish() {
    recordScalar("annOriginated", annOriginated);
    recordScalar("annReadvertised", annReadvertised);
    recordScalar("annHeard", annHeard);
    recordScalar("designatedSent", designatedSent);
    recordScalar("broadcastSent", broadcastSent);
    recordScalar("designatedRelayed", designatedRelayed);
    recordScalar("framesLostChannel", framesLostChannel);
    recordScalar("framesInRangeLowLoad", framesInRangeLowLoad);
    recordScalar("framesLostLowLoad", framesLostLowLoad);
    recordScalar("telemetryRows", teleRows);
    recordScalar("telemetryInvariantViolations", tele.invariantViolations());
    if (!nodeManifestPath.empty()) {
        FILE *f = RunFiles::instance().open(nodeManifestPath,
            "nodeId,sumoId,role,entryTime,exitTime,isAttackerNode,attackType,attackStart,"
            "attackStop,attackIntensity,requestsIssued,requestsSatisfied\n");
        const char *role = isContentProducer ? "producer" : (isForwarder ? "forwarder" : "consumer");
        std::string sumoId = mobility ? mobility->getExternalId() : "";
        std::fprintf(f, "%d,%s,%s,%.1f,%.1f,%d,%s,%.1f,%.1f,%.2f,%ld,%ld\n",
                     getParentModule()->getIndex(), sumoId.c_str(), role, createdAt.dbl(),
                     simTime().dbl(), nodeIsAttacker ? 1 : 0,
                     selfAttack ? selfAttack->getAttackType().c_str() : "None",
                     selfAttack ? selfAttack->getAttackStart() : -1.0,
                     selfAttack ? selfAttack->getAttackStop() : -1.0,
                     selfAttack ? selfAttack->getIntensity() : 0.0,
                     (long)interestsIssued, (long)interestsSatisfied);
        std::fflush(f);
    }
    if (nodeViewFile) std::fflush(nodeViewFile);
}

} // namespace veremivndn
