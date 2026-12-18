//
// VeReMiVNDN - Machine Learning Evasion (problem-space, detector-aware)
//
// The adversary pursues a cache-pollution objective (Interests for unpopular
// names that force misses and evictions) while shaping its own emission so that
// the per-neighbor features a monitor computes about it look benign. It cannot
// alter the monitor's feature vector directly; it can only choose how it
// transmits. The controllable emission parameters are
//
//   theta = (u, rho, c)
//     u   malicious (unpopular-name) Interest rate, Interests/s, u >= uMin
//     rho fraction of Interests drawn from the popular benign catalog (camouflage)
//     c   coefficient of variation of the inter-Interest gap (timing jitter)
//   and the total emission rate follows as r = u / (1 - rho).
//
// Every adaptation period the attacker measures the features its own recent
// emission produced, evaluates a gray-box surrogate of the monitor's decision
// over the documented features (request rate, miss/eviction rate, miss share,
// inter-arrival regularity), and takes projected sign-gradient DESCENT steps on
// the surrogate score, i.e. it moves toward the benign decision region. The
// projection keeps theta in its box; the lower bound u >= uMin is what keeps
// the attack an attack, and rho <= 1 - u / rMax keeps r within the radio budget.
//

#ifndef __VEREMIVNDN_MLEVASION_H
#define __VEREMIVNDN_MLEVASION_H

#include "../AttackBase.h"
#include "../../ndn/packets/NdnPackets_m.h"
#include <deque>
#include <string>
#include <vector>

namespace veremivndn {

class MLEvasion : public AttackBase
{
  private:
    // Emission parameters theta and their feasible box
    double umal, rho, cv;        // theta
    double rate;                 // derived: umal / (1 - rho)
    double rateMin, rateMax, rhoMax, cvMax;
    double uMin;                 // minimum malicious (unpopular-name) rate, Interests/s
    double stepSize;             // PGD step size, as a fraction of each box width
    int    pgdSteps;             // descent steps per adaptation
    double adaptPeriod;          // seconds between adaptations
    double featureWindow;        // seconds of own emission used to measure features

    // Surrogate: logistic over normalized features, attacker's prior knowledge
    std::vector<double> surW;    // weights for [reqRate, missRate, missShare, regularity]
    double surB;

    // Content model
    std::string targetPrefix;
    int poolSize;
    int catalogSize;
    double zipfAlpha;
    std::vector<double> zipfCdf;

    // Own-emission log: (time, isMalicious)
    std::deque<std::pair<simtime_t, bool>> emitted;

    cMessage *emitTimer = nullptr;
    cMessage *adaptTimer = nullptr;

    // Statistics
    long maliciousSent = 0, camouflageSent = 0, adaptations = 0;
    double lastSurrogate = 0.0, firstSurrogate = -1.0, initialSurrogate = 0.0;

    simsignal_t surrogateScoreSignal;
    simsignal_t rateSignal;
    simsignal_t rhoSignal;
    simsignal_t cvSignal;

  protected:
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;

    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override;
    virtual cMessage* manipulatePacket(cMessage *msg) override;

    // Features the monitor would compute from the given emission parameters,
    // using the measured realized behavior as the operating point.
    std::vector<double> featuresOf(double r, double p, double c) const;
    double surrogate(const std::vector<double> &phi) const;
    void adapt();
    void project();
    void emitOne();
    double nextGap();
    int drawCatalogItem();

  public:
    MLEvasion();
    virtual ~MLEvasion();
};

} // namespace veremivndn

#endif
