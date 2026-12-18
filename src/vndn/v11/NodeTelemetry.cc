//
// VeReMiVNDN v1.1 - per-node windowed telemetry
//
#include "NodeTelemetry.h"
#include <cmath>
#include <functional>
#include "../../ndn/tables/PIT.h"
#include "../../ndn/tables/CS.h"
#include "../../ndn/tables/FIB.h"

namespace veremivndn {

namespace {
inline size_t H(const std::string &s) { return std::hash<std::string>()(s); }
inline size_t H(const char *s) { return std::hash<std::string>()(std::string(s)); }

// Data is valid when it is signed and the signature matches the signer the
// packet names. This is the check a consumer applies; a forged or modified
// packet fails it.
inline bool dataValid(DataPacket *d) {
    if (!d->isSigned()) return false;
    std::string sig = d->getSignature(), signer = d->getSignerId();
    if (sig.empty() || signer.empty()) return false;
    return sig == "SIG_" + signer;
}
} // namespace

void NodeTelemetry::init(const std::string &selfName, simtime_t createdAt,
                         PIT *p, CS *c, FIB *f) {
    self = selfName;
    selfHash = H(selfName);
    created = createdAt;
    pit = p; cs = c; fib = f;
    snaps.push_back(takeSnapshot((long)std::floor(createdAt.dbl())));
}

void NodeTelemetry::check(bool ok, const char *what) {
    if (!ok) {
        ++violations;
        EV_WARN << "telemetry invariant violated at " << self << ": " << what << endl;
    }
}

NodeTelemetry::Bucket &NodeTelemetry::cur(simtime_t now) {
    long sec = (long)std::floor(now.dbl());
    if (buckets.empty() || buckets.back().sec != sec) {
        Bucket b; b.sec = sec;
        buckets.push_back(std::move(b));
        while (!buckets.empty() && buckets.front().sec <= sec - W) buckets.pop_front();
    }
    return buckets.back();
}

NodeTelemetry::Snapshot NodeTelemetry::takeSnapshot(long sec) const {
    Snapshot s; s.sec = sec;
    if (pit) {
        s.pitIns = pit->getTotalInsertions(); s.pitSat = pit->getTotalSatisfied();
        s.pitExp = pit->getTotalExpirations(); s.pitRem = pit->getTotalRemovals();
        s.pitAgg = pit->getTotalAggregated();
        s.pitSojourn = pit->getSojournSum(); s.pitSojournN = pit->getSojournCount();
    }
    if (cs) { s.csHits = cs->getTotalHits(); s.csMisses = cs->getTotalMisses(); }
    if (fib) {
        s.fibAdds = fib->getRouteAdds(); s.fibUpd = fib->getRouteUpdates();
        s.fibBest = fib->getBestChanges(); s.fibExp = fib->getRouteExpirations();
        s.fibEvict = fib->getRouteEvictions();
    }
    return s;
}

void NodeTelemetry::rxFrame(cPacket *pkt, simtime_t now) {
    Bucket &b = cur(now);
    if (auto *bp = dynamic_cast<BeaconPacket *>(pkt)) {
        ++b.rxBeacon;
        b.neighbors.insert(H(bp->getSenderId()));
        return;
    }
    int bytes = (int)pkt->getByteLength();
    if (auto *a = dynamic_cast<PrefixAnnouncement *>(pkt)) {
        ++b.rxAnn;
        b.annOrigins.insert(H(a->getOriginId()));
        std::string list = a->getPrefixList();
        size_t start = 0;
        while (start <= list.size()) {
            size_t comma = list.find(',', start);
            std::string pfx = list.substr(start, comma == std::string::npos ? std::string::npos
                                                                            : comma - start);
            if (!pfx.empty()) b.annPrefixes.insert(H(pfx));
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        // learned cost (advertised + 1): 0 only for an understated advertisement
        if (a->getCost() + 1 < b.annMinCost) b.annMinCost = a->getCost() + 1;
        b.annLifeSum += a->getRouteLifetime();
        ++b.pkts; b.pktBytes += bytes; b.pktBytesSq += (double)bytes * bytes;
        return;
    }
    if (dynamic_cast<NackPacket *>(pkt)) {
        ++b.rxNack;
        ++b.pkts; b.pktBytes += bytes; b.pktBytesSq += (double)bytes * bytes;
        return;
    }
    if (auto *i = dynamic_cast<InterestPacket *>(pkt)) {
        ++b.rxInterest;
        b.rxInterestBytes += bytes;
        b.hopSum += i->getHopCount();
        ++b.pkts; b.pktBytes += bytes; b.pktBytesSq += (double)bytes * bytes;
        if (lastInterestRx >= SIMTIME_ZERO) {
            double d = (now - lastInterestRx).dbl();
            ++b.iaN; b.iaSum += d; b.iaSq += d * d;
        }
        lastInterestRx = now;
        std::string name = i->getName();
        ++b.names[H(name)];
        ++b.nameNonce[H(name + "#" + std::to_string(i->getNonce()))];
        size_t p2 = name.find('/', 1);
        if (p2 != std::string::npos) p2 = name.find('/', p2 + 1);
        b.prefixes2.insert(H(name.substr(0, p2)));
        if (name.find("vehicle[") != std::string::npos || name.find("rsu[") != std::string::npos)
            ++b.idNames;
        if (self == i->getNextHopId()) ++b.designatedRx;
        // watchdog: the Interest I designated was relayed by somebody
        if (!wdPending.empty()) {
            // resolved only when the designated neighbour itself relays it
            auto it = wdPending.find(name + "#" + std::to_string(i->getNonce()));
            if (it != wdPending.end() && it->second.second == H(i->getSenderId())) {
                ++b.wdResolved; wdPending.erase(it);
            }
        }
        return;
    }
    if (auto *d = dynamic_cast<DataPacket *>(pkt)) {
        ++b.rxData;
        b.rxDataBytes += bytes;
        ++b.pkts; b.pktBytes += bytes; b.pktBytesSq += (double)bytes * bytes;
        bool valid = dataValid(d);
        if (d->isSigned()) ++b.dataSigned;
        if (valid) ++b.dataValid;
        if (d->getTrustScore() < 0.5) ++b.dataLowTrust;
        // older than its freshness period when it is heard
        if (d->getFreshnessPeriod() > 0 && now - d->getTimestamp() > d->getFreshnessPeriod()) ++b.dataStale;
        auto &sd = b.senderData[H(d->getSenderId())];
        if (valid) ++sd.first;
        ++sd.second;
        std::string name = d->getName();
        b.dataNames.insert(H(name));
        // watchdog: Data for a name I designated counts as answered
        if (!wdPending.empty()) {
            auto wn = wdByName.find(name);
            if (wn != wdByName.end()) {
                size_t snd = H(d->getSenderId());
                for (const std::string &k : wn->second) {
                    auto w = wdPending.find(k);
                    if (w != wdPending.end() && w->second.second == snd) { wdPending.erase(w); ++b.wdResolved; }
                }
            }
        }
        return;
    }
}

void NodeTelemetry::txFrame(cPacket *pkt, TxKind kind, simtime_t now) {
    Bucket &b = cur(now);
    switch (kind) {
        case TX_OWN_INTEREST: ++b.txOwnInterest; break;
        case TX_RELAY_INTEREST: ++b.txRelayInterest; break;
        case TX_DATA: ++b.txData; break;
        case TX_ANN: ++b.txAnn; break;
        default: break;
    }
    if (kind == TX_OWN_INTEREST || kind == TX_RELAY_INTEREST) {
        auto *i = static_cast<InterestPacket *>(pkt);
        std::string hop = i->getNextHopId();
        if (hop.empty()) ++b.txBroadcast;
        else {
            ++b.txDesignated;
            std::string name = i->getName();
            std::string key = name + "#" + std::to_string(i->getNonce());
            wdPending[key] = std::make_pair(now, H(hop));
            wdByName[name].push_back(key);
        }
    }
}

void NodeTelemetry::relayDelay(double d, simtime_t now) {
    Bucket &b = cur(now); b.fwdDelaySum += d; ++b.fwdDelayN;
}
void NodeTelemetry::relaySuppressed(simtime_t now) { ++cur(now).relaySuppressed; }
void NodeTelemetry::ownIssued(simtime_t now) { ++cur(now).ownIssued; }
void NodeTelemetry::ownSatisfied(double rtt, bool valid, simtime_t now) {
    Bucket &b = cur(now);
    if (valid) { ++b.ownSat; b.rttSum += rtt; b.rttSq += rtt * rtt; }
    else ++b.ownInvalid;
}
void NodeTelemetry::ownExpired(simtime_t now) { ++cur(now).ownExpired; }
void NodeTelemetry::drop(simtime_t now) { ++cur(now).drops; }

void NodeTelemetry::tick(simtime_t now) {
    Bucket &b = cur(now);
    // settle the watchdog: a designated Interest with no relay and no Data
    // within 0.5 s is counted unanswered
    for (auto it = wdPending.begin(); it != wdPending.end(); ) {
        if ((now - it->second.first).dbl() > 0.5) { ++b.wdUnanswered; it = wdPending.erase(it); }
        else ++it;
    }
    if (wdPending.empty()) wdByName.clear();
    else if (wdByName.size() > 4 * wdPending.size() + 64) {
        for (auto it = wdByName.begin(); it != wdByName.end(); ) {
            bool live = false;
            for (const std::string &k : it->second) if (wdPending.count(k)) { live = true; break; }
            if (!live) it = wdByName.erase(it); else ++it;
        }
    }
    long sec = (long)std::floor(now.dbl());
    {
        long done = sec - 1, c = 0;
        for (auto it = buckets.rbegin(); it != buckets.rend(); ++it)
            if (it->sec == done) { c = it->rxInterest; break; } else if (it->sec < done) break;
        if (longCounts.empty() || longCounts.back().first < done) longCounts.emplace_back(done, (int)c);
        while (!longCounts.empty() && longCounts.front().first < sec - LW) longCounts.pop_front();
    }
    if (snaps.empty() || snaps.back().sec != sec) {
        snaps.push_back(takeSnapshot(sec));
        while (snaps.size() > (size_t)W + 1) snaps.pop_front();
    }
}

std::string NodeTelemetry::header() {
    return
        // network (10)
        "interestRate,dataRate,avgInterestSize,avgDataSize,packetDropRate,avgHopCount,"
        "interestDataRatio,nackRate,avgRTT,jitter,"
        // NDN tables (15)
        "pitOccupancy,pitSize,avgPitLifetime,pitSatisfactionRate,fibSize,avgFibEntryHopCount,"
        "csOccupancy,csSize,cacheHitRatio,cacheMissRatio,avgCacheEntryAge,contentStoreDiversity,"
        "pendingInterestDiversity,faceUtilization,avgForwardingDelay,"
        // trust and security (8)
        "avgTrustScore,minTrustScore,maxTrustScore,trustVariance,signatureVerificationRate,"
        "signatureFailureRate,unsignedDataRatio,lowTrustPacketRatio,"
        // temporal (10)
        "interestRateVariance,burstiness,periodicity,trendSlope,interArrivalTimeMean,"
        "interArrivalTimeStdDev,windowInterestCount,windowDataCount,shortTermInterestRate,"
        "longTermInterestRate,"
        // naming and privacy (5)
        "nameEntropy,uniqueNamesRatio,repeatedNonceRatio,locationExposureRisk,anonymityScore,"
        // mobility (6)
        "speed,acceleration,direction,positionX,positionY,neighborCount,"
        // statistical (5)
        "totalPackets,totalBytes,avgPacketSize,packetSizeVariance,trafficEntropy,"
        // control plane (10, new in v1.1)
        "annRxRate,annTxRate,annDistinctPrefixes,annDistinctOrigins,annMinCost,annMeanLifetime,"
        "fibLearnedSize,fibChurnRate,fibBestChangeRate,fibEvictionRate,"
        // forwarding behaviour (9, new in v1.1)
        "designatedRxRate,relayTxRate,relaySuppressRate,designatedUnansweredRatio,"
        "broadcastFallbackRatio,ownRequestRate,ownSatisfactionRatio,ownInvalidDataRatio,"
        "pitAggregationRate,txDataRate,staleDataRatio";
}

void NodeTelemetry::writeFeatures(FILE *f, simtime_t now, double speed, double accel,
                                  double heading, double x, double y, double cbr) {
    const long sec = (long)std::floor(now.dbl());
    // The window covers the last W whole seconds that have a bucket. Rates are
    // per second of observed time, so a node younger than W is not diluted.
    double T = std::min((double)W, std::max(1.0, (now - created).dbl()));

    long rxI = 0, rxD = 0, rxN = 0, rxA = 0;
    long iBytes = 0, dBytes = 0, pkts = 0, pktBytes = 0, hopSum = 0;
    double pktSq = 0.0;
    long iaN = 0; double iaSum = 0.0, iaSq = 0.0;
    long dSigned = 0, dValid = 0, dLow = 0, dStale = 0;
    std::unordered_map<size_t, std::pair<int, int>> senders;
    std::unordered_map<size_t, int> names, nameNonce;
    std::unordered_set<size_t> dataNames, prefixes2, annPfx, annOrg, neigh;
    long idNames = 0;
    int annMin = INT_MAX; double annLife = 0.0;
    long txOwn = 0, txRelay = 0, txData = 0, txAnn = 0, txDes = 0, txBc = 0;
    long desRx = 0, relSup = 0, fwdN = 0; double fwdSum = 0.0;
    long ownIss = 0, ownSat = 0, ownExp = 0, ownInv = 0; double rttSum = 0.0, rttSq = 0.0;
    long drops = 0, wdRes = 0, wdUn = 0;
    std::vector<double> perSec;      // rxInterest per second, oldest first
    long lastSecInterests = 0;

    // Rows are written on whole seconds, so the window is the W completed
    // seconds [sec-W, sec-1]; the bucket of the current second is empty.
    long firstSec = sec - W;
    size_t bi = 0;
    for (long s = firstSec; s <= sec - 1; ++s) {
        while (bi < buckets.size() && buckets[bi].sec < s) ++bi;
        if (bi >= buckets.size() || buckets[bi].sec != s) {
            if (s >= (long)std::floor(created.dbl())) perSec.push_back(0.0);
            continue;
        }
        const Bucket &b = buckets[bi];
        perSec.push_back((double)b.rxInterest);
        if (s == sec - 1) lastSecInterests = b.rxInterest;
        rxI += b.rxInterest; rxD += b.rxData; rxN += b.rxNack; rxA += b.rxAnn;
        iBytes += b.rxInterestBytes; dBytes += b.rxDataBytes;
        pkts += b.pkts; pktBytes += b.pktBytes; pktSq += b.pktBytesSq; hopSum += b.hopSum;
        iaN += b.iaN; iaSum += b.iaSum; iaSq += b.iaSq;
        dSigned += b.dataSigned; dValid += b.dataValid; dLow += b.dataLowTrust; dStale += b.dataStale;
        for (const auto &kv : b.senderData) {
            auto &p = senders[kv.first]; p.first += kv.second.first; p.second += kv.second.second;
        }
        for (const auto &kv : b.names) names[kv.first] += kv.second;
        for (const auto &kv : b.nameNonce) nameNonce[kv.first] += kv.second;
        dataNames.insert(b.dataNames.begin(), b.dataNames.end());
        prefixes2.insert(b.prefixes2.begin(), b.prefixes2.end());
        annPfx.insert(b.annPrefixes.begin(), b.annPrefixes.end());
        annOrg.insert(b.annOrigins.begin(), b.annOrigins.end());
        idNames += b.idNames;
        if (b.annMinCost < annMin) annMin = b.annMinCost;
        annLife += b.annLifeSum;
        if (s >= sec - 2) neigh.insert(b.neighbors.begin(), b.neighbors.end());
        txOwn += b.txOwnInterest; txRelay += b.txRelayInterest; txData += b.txData; txAnn += b.txAnn;
        txDes += b.txDesignated; txBc += b.txBroadcast;
        desRx += b.designatedRx; relSup += b.relaySuppressed;
        fwdN += b.fwdDelayN; fwdSum += b.fwdDelaySum;
        ownIss += b.ownIssued; ownSat += b.ownSat; ownExp += b.ownExpired; ownInv += b.ownInvalid;
        rttSum += b.rttSum; rttSq += b.rttSq;
        drops += b.drops; wdRes += b.wdResolved; wdUn += b.wdUnanswered;
    }

    // long-window Interest rate over the last LW completed seconds
    long longI = 0;
    for (const auto &lc : longCounts) if (lc.first >= sec - LW && lc.first <= sec - 1) longI += lc.second;
    double TL = std::min((double)LW, std::max(1.0, (now - created).dbl()));

    // ---- table readings ----------------------------------------------------
    Snapshot nowS = takeSnapshot(sec);
    const Snapshot &oldS = snaps.empty() ? nowS : snaps.front();
    double snapT = std::max(1.0, (double)(nowS.sec - oldS.sec));
    int pitSize = pit ? pit->getSize() : 0;
    int pitMax = pit ? pit->getMaxSize() : 1;
    check(pitSize >= 0 && pitSize <= pitMax, "PIT size out of range");
    long pitSatW = nowS.pitSat - oldS.pitSat, pitExpW = nowS.pitExp - oldS.pitExp;
    long pitRemW = nowS.pitRem - oldS.pitRem;
    long pitSojN = nowS.pitSojournN - oldS.pitSojournN;
    double avgPitLife = pitSojN > 0 ? (nowS.pitSojourn - oldS.pitSojourn) / pitSojN : 0.0;
    double pitSatRate = pitRemW > 0 ? (double)pitSatW / (double)pitRemW : 0.0;
    check(pitSatRate >= 0.0 && pitSatRate <= 1.0, "PIT satisfaction rate outside [0,1]");
    (void)pitExpW;
    int csSize = cs ? cs->getSize() : 0;
    int csMax = cs ? cs->getMaxSizeValue() : 1;
    long hitsW = nowS.csHits - oldS.csHits, missW = nowS.csMisses - oldS.csMisses;
    double hitRatio = (hitsW + missW) > 0 ? (double)hitsW / (double)(hitsW + missW) : 0.0;
    double missRatio = (hitsW + missW) > 0 ? (double)missW / (double)(hitsW + missW) : 0.0;
    double cacheAge = 0.0;
    if (cs && csSize > 0) {
        double sum = 0.0; int n = 0;
        for (const auto &kv : cs->getEntries()) { sum += (now - kv.second->insertionTime).dbl(); ++n; }
        cacheAge = n ? sum / n : 0.0;
    }
    int fibStatic = fib ? fib->getSize() : 0;
    int fibLearned = fib ? fib->getLearnedSize() : 0;
    double fibCost = fib ? fib->meanLearnedCost() : 0.0;
    double fibChurn = ((nowS.fibAdds - oldS.fibAdds) + (nowS.fibExp - oldS.fibExp)
                       + (nowS.fibEvict - oldS.fibEvict)) / snapT;
    double fibBestRate = (nowS.fibBest - oldS.fibBest) / snapT;
    double fibEvictRate = (nowS.fibEvict - oldS.fibEvict) / snapT;
    double pitAggRate = (nowS.pitAgg - oldS.pitAgg) / snapT;

    // ---- derived -----------------------------------------------------------
    double interestRate = rxI / T, dataRate = rxD / T;
    double avgISize = rxI ? (double)iBytes / rxI : 0.0;
    double avgDSize = rxD ? (double)dBytes / rxD : 0.0;
    long ndnRx = rxI + rxD + rxN + rxA;
    double dropRate = ndnRx ? std::min(1.0, (double)drops / ndnRx) : 0.0;
    double avgHop = rxI ? (double)hopSum / rxI : 0.0;
    double idRatio = rxD ? (double)rxI / rxD : 0.0;
    double nackRate = rxN / T;
    double avgRtt = ownSat ? rttSum / ownSat : 0.0;
    double jitter = ownSat > 1 ? std::sqrt(std::max(0.0, rttSq / ownSat - avgRtt * avgRtt)) : 0.0;

    double tAvg = 1.0, tMin = 1.0, tMax = 1.0, tVar = 0.0;
    if (!senders.empty()) {
        double sum = 0.0, sq = 0.0; tMin = 1.0; tMax = 0.0;
        for (const auto &kv : senders) {
            double t = (double)kv.second.first / (double)kv.second.second;
            sum += t; sq += t * t; tMin = std::min(tMin, t); tMax = std::max(tMax, t);
        }
        tAvg = sum / senders.size();
        tVar = std::max(0.0, sq / senders.size() - tAvg * tAvg);
    }
    double sigRate = rxD ? (double)dValid / rxD : 1.0;
    double sigFail = rxD ? 1.0 - sigRate : 0.0;
    double unsignedRatio = rxD ? (double)(rxD - dSigned) / rxD : 0.0;
    double lowTrust = rxD ? (double)dLow / rxD : 0.0;

    double rateVar = 0.0, period = 0.0, slope = 0.0;
    size_t n = perSec.size();
    if (n >= 2) {
        double mean = 0.0; for (double v : perSec) mean += v; mean /= n;
        double var = 0.0; for (double v : perSec) var += (v - mean) * (v - mean);
        rateVar = var / n;
        if (var > 0.0) {
            double ac = 0.0;
            for (size_t k = 1; k < n; ++k) ac += (perSec[k] - mean) * (perSec[k - 1] - mean);
            period = ac / var;
        }
        double sx = 0, sy = 0, sxy = 0, sx2 = 0;
        for (size_t k = 0; k < n; ++k) { sx += k; sy += perSec[k]; sxy += k * perSec[k]; sx2 += (double)k * k; }
        double den = n * sx2 - sx * sx;
        slope = den > 0 ? (n * sxy - sx * sy) / den : 0.0;
    }
    double iaMean = iaN ? iaSum / iaN : 0.0;
    double iaStd = iaN > 1 ? std::sqrt(std::max(0.0, iaSq / iaN - iaMean * iaMean)) : 0.0;
    double burst = iaMean > 0 ? iaStd / iaMean : 0.0;

    double entropy = 0.0;
    if (rxI > 0) for (const auto &kv : names) {
        double p = (double)kv.second / rxI; entropy -= p * std::log2(p);
    }
    double uniqueRatio = rxI ? (double)names.size() / rxI : 0.0;
    long repeated = 0;
    for (const auto &kv : nameNonce) if (kv.second > 1) repeated += kv.second - 1;
    double repNonce = rxI ? (double)repeated / rxI : 0.0;
    double exposure = rxI ? (double)idNames / rxI : 0.0;

    double avgPkt = pkts ? (double)pktBytes / pkts : 0.0;
    double pktVar = pkts ? std::max(0.0, pktSq / pkts - avgPkt * avgPkt) : 0.0;
    double tEnt = 0.0;
    {
        double tot = (double)(rxI + rxD + rxN + rxA);
        if (tot > 0) for (long c : {rxI, rxD, rxN, rxA}) if (c > 0) { double p = c / tot; tEnt -= p * std::log2(p); }
    }
    long wdTot = wdRes + wdUn;
    double wdRatio = wdTot ? (double)wdUn / wdTot : 0.0;
    long txI = txDes + txBc;
    double bcRatio = txI ? (double)txBc / txI : 0.0;
    long ownDone = ownSat + ownExp + ownInv;
    double ownSatRatio = ownDone ? (double)ownSat / ownDone : 0.0;
    double ownInvRatio = ownDone ? (double)ownInv / ownDone : 0.0;
    check(ownSatRatio <= 1.0 && sigRate <= 1.0 && hitRatio <= 1.0, "ratio above 1");
    (void)txOwn;

    std::fprintf(f,
        "%.4f,%.4f,%.2f,%.2f,%.5f,%.4f,%.4f,%.4f,%.5f,%.5f,"
        "%.5f,%d,%.4f,%.5f,%d,%.4f,%.5f,%d,%.5f,%.5f,%.3f,%zu,%zu,%.5f,%.5f,"
        "%.5f,%.5f,%.5f,%.5f,%.5f,%.5f,%.5f,%.5f,"
        "%.4f,%.4f,%.4f,%.4f,%.5f,%.5f,%ld,%ld,%.4f,%.4f,"
        "%.4f,%.5f,%.5f,%.5f,%.5f,"
        "%.3f,%.3f,%.4f,%.2f,%.2f,%zu,"
        "%ld,%ld,%.2f,%.2f,%.4f,"
        "%.4f,%.4f,%zu,%zu,%d,%.3f,%d,%.4f,%.4f,%.4f,"
        "%.4f,%.4f,%.4f,%.5f,%.5f,%.4f,%.5f,%.5f,%.4f,%.4f,%.5f",
        interestRate, dataRate, avgISize, avgDSize, dropRate, avgHop, idRatio, nackRate, avgRtt, jitter,
        (double)pitSize / pitMax, pitSize, avgPitLife, pitSatRate, fibStatic + fibLearned, fibCost,
        (double)csSize / std::max(1, csMax), csSize, hitRatio, missRatio, cacheAge,
        dataNames.size(), prefixes2.size(), cbr, fwdN ? fwdSum / fwdN : 0.0,
        tAvg, tMin, tMax, tVar, sigRate, sigFail, unsignedRatio, lowTrust,
        rateVar, burst, period, slope, iaMean, iaStd, rxI, rxD, (double)lastSecInterests, longI / TL,
        entropy, uniqueRatio, repNonce, exposure, 1.0 - exposure,
        speed, accel, heading, x, y, neigh.size(),
        pkts, pktBytes, avgPkt, pktVar, tEnt,
        rxA / T, txAnn / T, annPfx.size(), annOrg.size(), annMin == INT_MAX ? -1 : annMin,
        rxA ? annLife / rxA : 0.0, fibLearned, fibChurn, fibBestRate, fibEvictRate,
        desRx / T, txRelay / T, relSup / T, wdRatio, bcRatio, ownIss / T, ownSatRatio, ownInvRatio,
        pitAggRate, txData / T, rxD ? (double)dStale / rxD : 0.0);
}

} // namespace veremivndn
