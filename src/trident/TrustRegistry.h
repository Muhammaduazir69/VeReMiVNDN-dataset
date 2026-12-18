//
// TRIDENT-VNDN - RSU-side shared trust table and data-plane gate (header)
//
// The RSUs share one trust table over their backhaul. Vehicles report the
// outcome of the Data replies they verify (sampled monitoring), the edge
// controller turns that evidence into trust and a quarantine set, and the
// quarantine set is broadcast to every vehicle once per control tick. This
// module holds that shared state and the per-frame gate every honest receiver
// applies, so that TRIDENT and the re-implemented baselines (verify-before-
// consume, Interest-Key Binding, detect-and-block with or without expiry) run in
// one harness and differ only in the defense mode. The RATELIMIT mode is kept for
// completeness but is not used in the reported evaluation.
//
#ifndef __VEREMIVNDN_TRUSTREGISTRY_H
#define __VEREMIVNDN_TRUSTREGISTRY_H

#include <omnetpp.h>
#include <map>
#include <set>
#include <string>
#include <functional>

using namespace omnetpp;

namespace veremivndn {

class DataPacket;

struct Bucket { double tokens = -1; simtime_t last = 0; };

enum class DefenseMode { NONE, TRIDENT, BLOCK, RATELIMIT, IKB, VBC };

// Outcome of the receiver-side gate for one frame.
enum class GateVerdict { ACCEPT, DROP_QUARANTINE, DROP_TRUST, DROP_RATE,
                         DROP_INVALID, DROP_OVERLOAD };

class TrustRegistry : public cSimpleModule
{
  public:
    TrustRegistry() {}
    virtual ~TrustRegistry() {}

    static TrustRegistry *get(cModule *anyModule);

    // ---- configuration (read by the data plane) ----
    DefenseMode mode() const { return defMode; }
    bool usesTrust() const { return defMode == DefenseMode::TRIDENT || defMode == DefenseMode::BLOCK; }
    bool prongForward() const { return pForward; }
    bool prongCache() const { return pCache; }
    bool prongQuarantine() const { return pQuarantine; }
    double tauCache() const { return tauCacheV; }
    double blockThreshold() const { return blockThr; }
    double blockExpiry() const { return blockExp; }
    void countUnsolicited() { ++dropUnsolicited; }

    // ---- trust table ----
    double getTrust(const std::string &vid) const;     // default 1.0
    bool   isQuarantined(const std::string &vid) const;
    int    numQuarantined() const { return (int)quarantined.size(); }
    void setTrust(const std::string &vid, double t);
    void setQuarantined(const std::string &vid, bool q);

    // ---- evidence: Beta reputation with exponential forgetting ----
    // r = invalid replies, s = valid replies, both decayed with time constant
    // forgetTau; belief of malice b = r / (r + s + 2) (Josang and Ismail 2002).
    void recordObservation(const std::string &vid, bool invalid);
    double observedBelief(const std::string &vid);

    // ---- imperfect upstream detector (false alarms on benign vehicles) ----
    double noiseBelief(const std::string &vid, bool benign);

    // ---- receiver-side gate, called once per received frame ----
    // rxId identifies the receiver (its verification budget and rate buckets).
    // isData is true for Data frames; validator is the end-to-end content check.
    GateVerdict gate(const std::string &rxId, const std::string &sender,
                     DataPacket *data, bool rxIsRsu,
                     const std::function<bool(DataPacket *)> &validator,
                     bool pitMatch = true, bool ownRequest = false);

    // Cache admission (prong 2): admit Data received from `sender`?
    bool admitToCache(const std::string &sender) const;
    int senderClass(const std::string &vid) const;

    // ---- accounting ----
    void countReport() { ++reportsSent; }
    void countListBroadcast(long entries) { listEntriesBroadcast += entries; ++listBroadcasts; }
    void countPurged(long n) { cachePurged += n; }

  protected:
    virtual void initialize() override;
    virtual void finish() override;
    virtual void refreshDisplay() const override;

  private:
    bool takeToken(std::map<std::string, Bucket> &, const std::string &key,
                   double rate, double burst);

    DefenseMode defMode = DefenseMode::NONE;
    bool pForward = true, pCache = true, pQuarantine = true;
    double gammaTrust = 2.0;
    double tauCacheV = 0.70;
    double evidenceSampling = 0.10;
    double forgetTau = 10.0;
    double verifyCapacity = 0.0;      // verifications/s per receiver, 0 = unlimited
    double rateLimit = 5.0;           // Data frames/s per neighbour (RATELIMIT)
    double rateBurst = 10.0;
    double blockThr = 0.5;            // BLOCK: belief that triggers isolation
    double blockExp = 0.0;            // BLOCK: isolation expiry in s, 0 = permanent
    long dropUnsolicited = 0;
    long dropVerifiedInvalid = 0;
    long dropTByClass[4] = {0, 0, 0, 0};
    long dropQByClass[4][2][2] = {};
    double falseAlarmRate = 0.0;      // episodes per benign vehicle per second
    double falseAlarmMeanDur = 8.0;   // s
    double falseAlarmBelief = 0.9;
    bool ikbFailClosed = false;
    long unverifiedAccepted = 0;

    std::map<std::string, double> trust;
    std::set<std::string> quarantined;

    struct Evidence { double r = 0, s = 0; simtime_t last = 0; };
    std::map<std::string, Evidence> evidence;

    struct Noise { simtime_t until = -1; simtime_t lastRoll = -1; };
    std::map<std::string, Noise> noise;

    std::map<std::string, Bucket> verifyBucket;          // per receiver
    std::map<std::string, Bucket> rateBucket;            // per (rx,sender)

    long quarantineEvents = 0, reinstateEvents = 0;
    long reportsSent = 0, verifications = 0, monitorVerifications = 0;
    long dropQuarantine = 0, dropTrust = 0, dropRate = 0, dropInvalid = 0, dropOverload = 0;
    long falseAlarmEpisodes = 0, listBroadcasts = 0, listEntriesBroadcast = 0, cachePurged = 0;
    long dataFramesGated = 0;

    simsignal_t activeQuarantinesSig = -1;
};

} // namespace veremivndn

#endif
