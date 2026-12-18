//
// VeReMiVNDN v1.1 - per-node windowed telemetry (the "node view")
//
// Replaces the v1.0.0 feature extractor for dataset generation. Every feature
// is computed over a trailing window of W seconds from one-second buckets, or
// is an instantaneous table reading. Nothing is accumulated since the node
// entered the scenario, so no feature encodes residence time. Cumulative
// table counters (PIT, CS, FIB) are differenced against a snapshot taken W
// seconds earlier.
//
#ifndef __VEREMIVNDN_NODETELEMETRY_H
#define __VEREMIVNDN_NODETELEMETRY_H

#include <omnetpp.h>
#include <climits>
#include <cstdio>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "../../ndn/packets/NdnPackets_m.h"

using namespace omnetpp;

namespace veremivndn {

class PIT;
class CS;
class FIB;

class NodeTelemetry {
  public:
    static const int W = 10;     // feature window, seconds
    static const int LW = 30;    // long window for longTermInterestRate

    enum TxKind { TX_OWN_INTEREST, TX_RELAY_INTEREST, TX_DATA, TX_ANN, TX_OTHER };

    void init(const std::string &selfName, simtime_t createdAt,
              PIT *pit, CS *cs, FIB *fib);

    // ---- event hooks (called by the node controller) ----------------------
    void rxFrame(cPacket *pkt, simtime_t now);
    void txFrame(cPacket *pkt, TxKind kind, simtime_t now);
    void relayDelay(double d, simtime_t now);
    void relaySuppressed(simtime_t now);
    void ownIssued(simtime_t now);
    void ownSatisfied(double rtt, bool valid, simtime_t now);
    void ownExpired(simtime_t now);
    void drop(simtime_t now);

    // ---- once per second ---------------------------------------------------
    // Rolls the buckets, takes the table snapshot and settles the watchdog.
    void tick(simtime_t now);

    // Column names of the feature block, comma separated, no trailing comma.
    static std::string header();
    // Appends the feature block for the window ending at `now`.
    void writeFeatures(FILE *f, simtime_t now, double speed, double accel,
                       double heading, double x, double y, double cbr);

    // Invariant report: number of violations seen (0 on a healthy run).
    long invariantViolations() const { return violations; }

  private:
    struct Bucket {
        long sec = -1;
        int rxInterest = 0, rxData = 0, rxNack = 0, rxAnn = 0, rxBeacon = 0;
        long rxInterestBytes = 0, rxDataBytes = 0;
        long pktBytes = 0; double pktBytesSq = 0.0; int pkts = 0;
        long hopSum = 0;
        int iaN = 0; double iaSum = 0.0, iaSq = 0.0;
        int dataSigned = 0, dataValid = 0, dataLowTrust = 0, dataStale = 0;
        std::unordered_map<size_t, std::pair<int, int>> senderData;   // sender -> (valid,total)
        std::unordered_map<size_t, int> names;       // Interest name -> count
        std::unordered_map<size_t, int> nameNonce;   // (name,nonce) -> count
        std::unordered_set<size_t> dataNames;
        std::unordered_set<size_t> prefixes2;
        int idNames = 0;
        std::unordered_set<size_t> annPrefixes, annOrigins;
        int annMinCost = INT_MAX; double annLifeSum = 0.0;
        std::unordered_set<size_t> neighbors;
        int txOwnInterest = 0, txRelayInterest = 0, txData = 0, txAnn = 0;
        int txDesignated = 0, txBroadcast = 0;
        int designatedRx = 0, relaySuppressed = 0;
        double fwdDelaySum = 0.0; int fwdDelayN = 0;
        int ownIssued = 0, ownSat = 0, ownExpired = 0, ownInvalid = 0;
        double rttSum = 0.0, rttSq = 0.0;
        int drops = 0;
        int wdResolved = 0, wdUnanswered = 0;
    };
    struct Snapshot {
        long sec = -1;
        long pitIns = 0, pitSat = 0, pitExp = 0, pitRem = 0, pitAgg = 0;
        double pitSojourn = 0.0; long pitSojournN = 0;
        long csHits = 0, csMisses = 0;
        long fibAdds = 0, fibUpd = 0, fibBest = 0, fibExp = 0, fibEvict = 0;
    };

    Bucket &cur(simtime_t now);
    Snapshot takeSnapshot(long sec) const;
    void check(bool ok, const char *what);

    std::string self;
    size_t selfHash = 0;
    simtime_t created;
    PIT *pit = nullptr;
    CS *cs = nullptr;
    FIB *fib = nullptr;

    std::deque<Bucket> buckets;        // newest at back, at most W
    std::deque<std::pair<long, int>> longCounts;   // (sec, rxInterest), at most LW
    std::deque<Snapshot> snaps;        // newest at back, at most W+1
    simtime_t lastInterestRx = -1;

    // watchdog over Interests sent to a designated next hop
    std::unordered_map<std::string, std::pair<simtime_t, size_t>> wdPending;   // name#nonce -> (sent, hop)
    std::unordered_map<std::string, std::vector<std::string>> wdByName;

    long violations = 0;
};

} // namespace veremivndn

#endif
