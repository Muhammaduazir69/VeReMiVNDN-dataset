//
// TRIDENT-VNDN - RSU-side shared trust table and data-plane gate
//
#include "TrustRegistry.h"
#include "../ndn/packets/NdnPackets_m.h"
#include <cmath>

namespace veremivndn {

Define_Module(TrustRegistry);

TrustRegistry *TrustRegistry::get(cModule *anyModule)
{
    if (!anyModule) return nullptr;
    cModule *sys = anyModule->getSimulation()->getSystemModule();
    if (!sys) return nullptr;
    return dynamic_cast<TrustRegistry *>(sys->getSubmodule("trustRegistry"));
}

void TrustRegistry::initialize()
{
    std::string m = par("defenseMode").stdstringValue();
    if (m == "trident") defMode = DefenseMode::TRIDENT;
    else if (m == "block") defMode = DefenseMode::BLOCK;
    else if (m == "ratelimit") defMode = DefenseMode::RATELIMIT;
    else if (m == "ikb") defMode = DefenseMode::IKB;
    else if (m == "vbc") defMode = DefenseMode::VBC;
    else if (m == "none") defMode = DefenseMode::NONE;
    else throw cRuntimeError("TrustRegistry: unknown defenseMode '%s'", m.c_str());

    pForward          = par("prongForward");
    pCache            = par("prongCache");
    pQuarantine       = par("prongQuarantine");
    gammaTrust        = par("gammaTrust");
    tauCacheV         = par("tauCache");
    evidenceSampling  = par("evidenceSampling");
    forgetTau         = par("forgetTau").doubleValue();
    verifyCapacity    = par("verifyCapacity");
    rateLimit         = par("rateLimit");
    rateBurst         = par("rateBurst");
    blockThr          = par("blockThreshold");
    blockExp          = par("blockExpiry").doubleValue();
    falseAlarmRate    = par("falseAlarmRate");
    falseAlarmMeanDur = par("falseAlarmMeanDuration").doubleValue();
    falseAlarmBelief  = par("falseAlarmBelief");
    ikbFailClosed     = par("ikbFailClosed");

    activeQuarantinesSig = registerSignal("activeQuarantines");
    WATCH(quarantineEvents);
    WATCH(reinstateEvents);
    EV_INFO << "TrustRegistry online, defenseMode=" << m << endl;
}

double TrustRegistry::getTrust(const std::string &vid) const
{
    auto it = trust.find(vid);
    return (it == trust.end()) ? 1.0 : it->second;
}

bool TrustRegistry::isQuarantined(const std::string &vid) const
{
    return quarantined.find(vid) != quarantined.end();
}

void TrustRegistry::setTrust(const std::string &vid, double t)
{
    trust[vid] = std::min(1.0, std::max(0.0, t));
}

void TrustRegistry::setQuarantined(const std::string &vid, bool q)
{
    bool was = isQuarantined(vid);
    if (q && !was) {
        quarantined.insert(vid);
        quarantineEvents++;
        emit(activeQuarantinesSig, (long)quarantined.size());
    }
    else if (!q && was) {
        quarantined.erase(vid);
        reinstateEvents++;
        emit(activeQuarantinesSig, (long)quarantined.size());
    }
}

void TrustRegistry::recordObservation(const std::string &vid, bool invalid)
{
    if (vid.empty()) return;
    Evidence &e = evidence[vid];
    double f = std::exp(-(simTime() - e.last).dbl() / forgetTau);
    e.r *= f; e.s *= f; e.last = simTime();
    if (invalid) e.r += 1.0; else e.s += 1.0;
}

double TrustRegistry::observedBelief(const std::string &vid)
{
    auto it = evidence.find(vid);
    if (it == evidence.end()) return 0.0;
    Evidence &e = it->second;
    double f = std::exp(-(simTime() - e.last).dbl() / forgetTau);
    double r = e.r * f, s = e.s * f;
    return r / (r + s + 2.0);
}

double TrustRegistry::noiseBelief(const std::string &vid, bool benign)
{
    if (!benign || falseAlarmRate <= 0.0) return 0.0;
    Noise &n = noise[vid];
    simtime_t now = simTime();
    if (n.lastRoll < SimTime::ZERO) n.lastRoll = now;
    double el = (now - n.lastRoll).dbl();
    n.lastRoll = now;
    if (now >= n.until && el > 0.0) {
        double p = 1.0 - std::exp(-falseAlarmRate * el);
        if (uniform(0.0, 1.0) < p) {
            n.until = now + exponential(falseAlarmMeanDur);
            ++falseAlarmEpisodes;
        }
    }
    return (now < n.until) ? falseAlarmBelief : 0.0;
}

bool TrustRegistry::takeToken(std::map<std::string, Bucket> &bk, const std::string &key,
                              double rate, double burst)
{
    Bucket &b = bk[key];
    simtime_t now = simTime();
    if (b.tokens < 0) { b.tokens = burst; b.last = now; }
    b.tokens = std::min(burst, b.tokens + rate * (now - b.last).dbl());
    b.last = now;
    if (b.tokens >= 1.0) { b.tokens -= 1.0; return true; }
    return false;
}

GateVerdict TrustRegistry::gate(const std::string &rxId, const std::string &sender,
                                DataPacket *data, bool rxIsRsu,
                                const std::function<bool(DataPacket *)> &validator,
                                bool pitMatch, bool ownRequest)
{
    if (defMode == DefenseMode::NONE || sender.empty()) return GateVerdict::ACCEPT;
    if (data) dataFramesGated++;

    if (usesTrust()) {
        // Sampled end-to-end verification: a vehicle verifies a fraction sigma of
        // the Data it is about to use (the frame matches one of its PIT
        // entries), within its verification budget, and reports every outcome
        // to the RSU. A frame that fails the check is dropped, so the PIT entry
        // stays open for the authentic reply.
        int cls = senderClass(sender);
        if (data && !rxIsRsu && pitMatch && uniform(0.0, 1.0) < evidenceSampling) {
            if (verifyCapacity <= 0.0 ||
                takeToken(verifyBucket, rxId, verifyCapacity, verifyCapacity)) {
                ++verifications; ++monitorVerifications;
                bool ok = validator(data);
                recordObservation(sender, !ok);
                if (!ok) { ++reportsSent; ++dropVerifiedInvalid; return GateVerdict::DROP_INVALID; }
            }
        }
        bool quarantineActive = (defMode == DefenseMode::BLOCK) || pQuarantine;
        if (quarantineActive && isQuarantined(sender)) {
            ++dropQuarantine;
            ++dropQByClass[cls][data ? 1 : 0][rxIsRsu ? 1 : 0];
            return GateVerdict::DROP_QUARANTINE;
        }
        if (defMode == DefenseMode::TRIDENT && pForward && data && !rxIsRsu) {
            double t = getTrust(sender);
            if (t < 1.0 && uniform(0.0, 1.0) >= std::pow(t, gammaTrust)) {
                ++dropTrust;
                ++dropTByClass[cls];
                return GateVerdict::DROP_TRUST;
            }
        }
        return GateVerdict::ACCEPT;
    }
    if (defMode == DefenseMode::RATELIMIT) {
        if (data && !rxIsRsu &&
            !takeToken(rateBucket, rxId + "|" + sender, rateLimit, rateBurst)) {
            ++dropRate;
            return GateVerdict::DROP_RATE;
        }
        return GateVerdict::ACCEPT;
    }
    if (defMode == DefenseMode::IKB || defMode == DefenseMode::VBC) {
        // IKB: every forwarder verifies a Data packet that is about to satisfy
        // one of its PIT entries (unsolicited Data is dropped by the caller
        // without verification, as in NFD). VBC: only the consumer verifies
        // replies to its own requests before they may consume its PIT entry;
        // relays forward without checking.
        bool check = data && !rxIsRsu && (defMode == DefenseMode::IKB ? pitMatch : ownRequest);
        if (check) {
            if (verifyCapacity > 0.0 &&
                !takeToken(verifyBucket, rxId, verifyCapacity, verifyCapacity)) {
                if (ikbFailClosed) { ++dropOverload; return GateVerdict::DROP_OVERLOAD; }
                ++unverifiedAccepted;
                return GateVerdict::ACCEPT;
            }
            ++verifications;
            if (!validator(data)) { ++dropInvalid; return GateVerdict::DROP_INVALID; }
        }
        return GateVerdict::ACCEPT;
    }
    return GateVerdict::ACCEPT;
}

int TrustRegistry::senderClass(const std::string &vid) const
{
    // 0 benign vehicle, 1 forging insider, 2 other insider, 3 RSU or unknown.
    // Insiders are the vehicles whose index ends in 5; the tens digit selects
    // the attack (0-2 poisoning, 5 impersonation, 6 forgery), as in the ini.
    size_t a = vid.find('['), b = vid.find(']');
    if (vid.rfind("vehicle", 0) != 0 || a == std::string::npos || b == std::string::npos) return 3;
    int idx = std::atoi(vid.substr(a + 1, b - a - 1).c_str());
    if (idx % 10 != 5) return 0;
    int t = (idx / 10) % 10;
    return (t <= 2 || t == 5 || t == 6) ? 1 : 2;
}

bool TrustRegistry::admitToCache(const std::string &sender) const
{
    if (defMode != DefenseMode::TRIDENT || !pCache || sender.empty()) return true;
    if (isQuarantined(sender)) return false;
    return getTrust(sender) >= tauCacheV;
}

void TrustRegistry::refreshDisplay() const
{
    char t[48];
    snprintf(t, sizeof(t), "Q:%d", (int)quarantined.size());
    getDisplayString().setTagArg("t", 0, t);
}

void TrustRegistry::finish()
{
    recordScalar("totalQuarantineEvents", quarantineEvents);
    recordScalar("totalReinstateEvents",  reinstateEvents);
    recordScalar("quarantinedAtEnd",      (long)quarantined.size());
    recordScalar("verifications",         verifications);
    recordScalar("monitorVerifications",  monitorVerifications);
    recordScalar("reportsSent",           reportsSent);
    recordScalar("dataFramesGated",       dataFramesGated);
    recordScalar("dropQuarantine",        dropQuarantine);
    recordScalar("dropTrust",             dropTrust);
    recordScalar("dropRate",              dropRate);
    recordScalar("dropInvalid",           dropInvalid);
    recordScalar("dropOverload",          dropOverload);
    recordScalar("unverifiedAccepted",    unverifiedAccepted);
    recordScalar("dropUnsolicited",       dropUnsolicited);
    recordScalar("dropVerifiedInvalid",   dropVerifiedInvalid);
    static const char *cn[4] = {"Benign", "Forger", "Insider", "Rsu"};
    for (int c = 0; c < 4; c++) {
        recordScalar((std::string("dropTrust") + cn[c]).c_str(), dropTByClass[c]);
        recordScalar((std::string("dropQInterestAtVeh") + cn[c]).c_str(), dropQByClass[c][0][0]);
        recordScalar((std::string("dropQInterestAtRsu") + cn[c]).c_str(), dropQByClass[c][0][1]);
        recordScalar((std::string("dropQData") + cn[c]).c_str(), dropQByClass[c][1][0] + dropQByClass[c][1][1]);
    }
    recordScalar("falseAlarmEpisodes",    falseAlarmEpisodes);
    recordScalar("listBroadcasts",        listBroadcasts);
    recordScalar("listEntriesBroadcast",  listEntriesBroadcast);
    recordScalar("cachePurged",           cachePurged);
}

} // namespace veremivndn
