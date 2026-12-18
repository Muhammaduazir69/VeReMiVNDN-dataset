//
// TRIDENT-VNDN - Closed-loop trust controller at the RSU edge
//
// Once per control tick the controller reads, for every vehicle, the belief of
// malice b_n (Beta-reputation evidence reported by the vehicles' sampled
// verification, plus the false alarms of an imperfect upstream detector when
// that model is switched on), integrates the trust ODE
//     dT_n/dt = -alpha b_n + beta (1 - T_n)
// by forward Euler, and runs a hysteresis quarantine (enter after T_n < tau_T
// with b_n >= tau_evidence has held for W_quar, leave once T_n >= tau_reinstate). The trust value and the
// quarantine set are published to the shared table that every receiver's gate
// reads (prongs 1 and 3); a new quarantine also triggers a purge of Content Store
// entries received from that sender (prong 2). In defenseMode "block" the same
// evidence drives a detect-and-block baseline: permanent isolation as soon as
// b_n >= blockThreshold, with no trust dynamics and no reinstatement.
//
#include "TridentController.h"
#include "TrustRegistry.h"
#include "../ndn/tables/CS.h"
#include <algorithm>

namespace veremivndn {

Define_Module(TridentController);

TridentController::~TridentController()
{
    cancelAndDelete(controlTimer);
}

void TridentController::initialize(int stage)
{
    if (stage == 0) {
        controlInterval   = par("controlInterval");
        alpha             = par("alpha");
        beta              = par("beta");
        tauQuarantine     = par("tauQuarantine");
        tauReinstate      = par("tauReinstate");
        tauEvidence       = par("tauEvidence");
        windowQuarantine  = par("windowQuarantine");
        enableMitigation  = par("enableMitigation");
        trustMinSig           = registerSignal("trustMin");
        activeQuarantinesSig  = registerSignal("activeQuarantines");
        collateralIsolatedSig = registerSignal("collateralIsolated");
        WATCH(currentQuarantined);
        WATCH(minTrustThisCycle);
    }
    else if (stage == 2) {
        registry = TrustRegistry::get(this);
        if (!registry) throw cRuntimeError("TridentController: no trustRegistry in network");
        controlTimer = new cMessage("tridentControl");
        scheduleAt(simTime() + controlInterval, controlTimer);
    }
}

void TridentController::handleMessage(cMessage *msg)
{
    if (msg == controlTimer) {
        if (enableMitigation && registry->usesTrust()) controlStep();
        scheduleAt(simTime() + controlInterval, controlTimer);
    } else {
        delete msg;
    }
}

void TridentController::purgeCaches(const std::string &vid)
{
    // Prong 2 (cleanse): every vehicle drops cached Data it received from the
    // newly quarantined sender, so a poisoned copy cannot be re-served.
    long purged = 0;
    cModule *network = getSystemModule();
    for (cModule::SubmoduleIterator it(network); !it.end(); ++it) {
        cModule *mod = *it;
        if (std::string(mod->getName()) != "vehicle") continue;
        cModule *ndn = mod->getSubmodule("ndnNode");
        if (!ndn) continue;
        if (CS *cs = dynamic_cast<CS *>(ndn->getSubmodule("cs")))
            purged += cs->purgeFromSender(vid);
    }
    registry->countPurged(purged);
}

void TridentController::controlStep()
{
    const bool blockMode = (registry->mode() == DefenseMode::BLOCK);
    const double dt = controlInterval.dbl();
    minTrustThisCycle = 1.0;
    currentQuarantined = 0;
    int collateralNow = 0;

    cModule *network = getSystemModule();
    for (cModule::SubmoduleIterator it(network); !it.end(); ++it) {
        cModule *mod = *it;
        if (std::string(mod->getName()) != "vehicle") continue;
        std::string vid = mod->getFullName();
        bool isAtt = mod->hasPar("hasAttackModule") && mod->par("hasAttackModule").boolValue();
        if (isAtt) {
            attackers.insert(vid);
            std::string at = mod->hasPar("attackType") ? mod->par("attackType").stdstringValue() : "";
            if (at == "ContentPoisoning" || at == "ProducerImpersonation" || at == "SignatureForgery")
                integrityAttackers.insert(vid);
        }

        TrustState &st = states[vid];
        st.belief = std::max(registry->observedBelief(vid), registry->noiseBelief(vid, !isAtt));

        if (blockMode) {
            if (!st.quarantined && st.belief >= registry->blockThreshold()) {
                st.quarantined = st.everQuarantined = true;
                st.quarantineCount++;
                if (st.firstQuarantineAt < SimTime::ZERO) st.firstQuarantineAt = simTime();
                st.lowTrustSince = simTime();          // reused as "blocked since"
                registry->setQuarantined(vid, true);
            }
            else if (st.quarantined && registry->blockExpiry() > 0.0 &&
                     (simTime() - st.lowTrustSince).dbl() >= registry->blockExpiry()) {
                // Detect-and-block with expiry: release after a fixed time; the
                // node is blocked again at once if its belief is still high.
                st.quarantined = false;
                st.reinstateCount++;
                registry->setQuarantined(vid, false);
            }
        }
        else {
            // Forward-Euler step of the trust ODE, clipped to [0,1].
            st.trust += (-alpha * st.belief + beta * (1.0 - st.trust)) * dt;
            st.trust = std::min(1.0, std::max(0.0, st.trust));
            // The dwell clock runs only while trust is low AND the evidence is
            // still present; a false alarm that has ended stops the clock even
            // though trust needs (1/beta) ln((1-T)/(1-tau_T)) s to climb back.
            if (st.trust < tauQuarantine && st.belief >= tauEvidence) {
                if (st.lowTrustSince < SimTime::ZERO) st.lowTrustSince = simTime();
            } else {
                st.lowTrustSince = -1;
            }
            if (!st.quarantined && registry->prongQuarantine()) {
                if (st.lowTrustSince >= SimTime::ZERO &&
                    simTime() - st.lowTrustSince >= windowQuarantine) {
                    st.quarantined = st.everQuarantined = true;
                    st.quarantineCount++;
                    if (st.firstQuarantineAt < SimTime::ZERO) st.firstQuarantineAt = simTime();
                    registry->setQuarantined(vid, true);
                    if (registry->prongCache()) purgeCaches(vid);
                }
            }
            else if (st.quarantined && st.trust >= tauReinstate) {
                st.quarantined = false;
                st.reinstateCount++;
                st.lowTrustSince = -1;
                registry->setQuarantined(vid, false);
            }
            registry->setTrust(vid, st.trust);
        }

        if (!isAtt && st.trust < tauReinstate) st.lowTrustSeconds += dt;
        if (st.quarantined) {
            st.quarantinedSeconds += dt;
            currentQuarantined++;
            if (!isAtt) collateralNow++;
        }
        minTrustThisCycle = std::min(minTrustThisCycle, st.trust);
    }
    registry->countListBroadcast(registry->numQuarantined());
    emit(trustMinSig, minTrustThisCycle);
    emit(activeQuarantinesSig, (long)currentQuarantined);
    emit(collateralIsolatedSig, (long)collateralNow);
}

void TridentController::refreshDisplay() const
{
    cModule *rsu = getParentModule();
    if (!rsu) return;
    char label[96];
    snprintf(label, sizeof(label), "TRIDENT Q:%d minT:%.2f", currentQuarantined, minTrustThisCycle);
    rsu->getDisplayString().setTagArg("t", 0, label);
}

void TridentController::finish()
{
    long totalQ = 0, totalR = 0, attQ = 0, intQ = 0, benQ = 0;
    int nAtt = 0, nBen = 0;
    double benIsoSec = 0, benLowSec = 0, sumIsoLat = 0; int nIsoLat = 0; long otherInsQ = 0;
    for (const auto &kv : states) {
        const std::string &vid = kv.first;
        const TrustState &st = kv.second;
        bool att = attackers.count(vid) > 0;
        totalQ += st.quarantineCount;
        totalR += st.reinstateCount;
        if (att) {
            nAtt++;
            if (st.everQuarantined) {
                attQ++;
                if (integrityAttackers.count(vid)) intQ++; else otherInsQ++;
                sumIsoLat += st.firstQuarantineAt.dbl(); nIsoLat++;
            }
        } else {
            nBen++;
            if (st.everQuarantined) benQ++;
            benIsoSec += st.quarantinedSeconds;
            benLowSec += st.lowTrustSeconds;
        }
    }
    recordScalar("totalQuarantineEvents", totalQ);
    recordScalar("totalReinstateEvents",  totalR);
    recordScalar("attackersMonitored",    nAtt);
    recordScalar("integrityAttackers",    (long)integrityAttackers.size());
    recordScalar("benignMonitored",       nBen);
    recordScalar("attackersEverQuarantined", attQ);
    recordScalar("integrityAttackersQuarantined", intQ);
    recordScalar("benignEverQuarantined", benQ);
    recordScalar("benignIsolatedSeconds", benIsoSec);
    recordScalar("benignLowTrustSeconds", benLowSec);
    recordScalar("otherInsidersQuarantined", otherInsQ);
    recordScalar("collateralIsolationRate", nBen > 0 ? (double)benQ / nBen : 0.0);
    recordScalar("integrityContainmentRate",
                 integrityAttackers.empty() ? 0.0 : (double)intQ / integrityAttackers.size());
    recordScalar("meanFirstQuarantineTime", nIsoLat > 0 ? sumIsoLat / nIsoLat : -1.0);
}

} // namespace veremivndn
