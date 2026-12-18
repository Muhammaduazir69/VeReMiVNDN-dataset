//
// VeReMiVNDN - Machine Learning Evasion (problem-space, detector-aware)
// See MLEvasion.h for the threat model.
//

#include "MLEvasion.h"
#include <algorithm>
#include <climits>
#include <cmath>

namespace veremivndn {

Define_Module(MLEvasion);

static double squash(double v, double scale) { return v / (v + scale); }
static double sigmoid(double z) { return 1.0 / (1.0 + std::exp(-z)); }

MLEvasion::MLEvasion() {}

MLEvasion::~MLEvasion() {
    cancelAndDelete(emitTimer);
    cancelAndDelete(adaptTimer);
}

void MLEvasion::initialize(int stage) {
    AttackBase::initialize(stage);
    if (stage != 0) return;

    // Initial theta: an unshaped, periodic pollution flood.
    umal    = getParameterDouble("initialRate", 20.0);
    rho     = 0.0;
    cv      = getParameterDouble("initialCv", 0.05);
    rateMax = getParameterDouble("rateMax", 20.0);
    rhoMax  = getParameterDouble("rhoMax", 0.9);
    cvMax   = getParameterDouble("cvMax", 1.5);
    uMin    = getParameterDouble("minMaliciousRate", 2.0);
    stepSize = getParameterDouble("epsilon", 0.05);
    pgdSteps = getParameterInt("pgdSteps", 10);
    adaptPeriod   = getParameterDouble("adaptPeriod", 2.0);
    featureWindow = getParameterDouble("featureWindow", 2.0);
    targetPrefix  = getParameter("targetPrefix", "/content");
    poolSize    = getParameterInt("unpopularPoolSize", 4000);
    catalogSize = getParameterInt("catalogSize", 200);
    zipfAlpha   = getParameterDouble("catalogZipfAlpha", 0.9);

    // Gray-box surrogate. The attacker knows which traffic statistics a monitor
    // uses (they are published) but not the trained weights, so it assumes a
    // logistic decision that grows with request rate, miss rate and miss share
    // and with inter-arrival regularity. Weights are a prior, not a copy of the
    // deployed detector.
    surW = { getParameterDouble("wReqRate", 4.0), getParameterDouble("wMissRate", 4.0),
             getParameterDouble("wMissShare", 2.0), getParameterDouble("wRegularity", 3.0) };
    surB = getParameterDouble("surrogateBias", -5.0);

    double norm = 0.0;
    for (int k = 1; k <= catalogSize; ++k) norm += 1.0 / std::pow((double)k, zipfAlpha);
    double acc = 0.0;
    for (int k = 1; k <= catalogSize; ++k) {
        acc += (1.0 / std::pow((double)k, zipfAlpha)) / norm;
        zipfCdf.push_back(acc);
    }

    rate = umal;
    initialSurrogate = surrogate(featuresOf(umal, rho, cv));
    surrogateScoreSignal = registerSignal("mlEvasionSurrogate");
    rateSignal = registerSignal("mlEvasionRate");
    rhoSignal  = registerSignal("mlEvasionRho");
    cvSignal   = registerSignal("mlEvasionCv");
    project();
}

void MLEvasion::handleMessage(cMessage *msg) {
    if (msg == emitTimer) {
        if (attackActive) emitOne();
        scheduleAt(simTime() + nextGap(), emitTimer);
    }
    else if (msg == adaptTimer) {
        if (attackActive) adapt();
        scheduleAt(simTime() + adaptPeriod, adaptTimer);
    }
    else {
        AttackBase::handleMessage(msg);
    }
}

void MLEvasion::startAttack() {
    logAttackEvent("START", "Detector-aware evasion (cache-pollution objective)");
    if (!emitTimer) {
        emitTimer = new cMessage("mlEvasionEmit");
        scheduleAt(simTime() + nextGap(), emitTimer);
    }
    if (!adaptTimer) {
        adaptTimer = new cMessage("mlEvasionAdapt");
        scheduleAt(simTime() + adaptPeriod, adaptTimer);
    }
    stats.attacksLaunched++;
}

void MLEvasion::stopAttack() {
    logAttackEvent("STOP", "malicious=" + std::to_string(maliciousSent) +
                           " camouflage=" + std::to_string(camouflageSent));
    cancelAndDelete(emitTimer);   emitTimer = nullptr;
    cancelAndDelete(adaptTimer);  adaptTimer = nullptr;
}

// Emission is driven by emitTimer; the base tick has nothing extra to do.
void MLEvasion::executeAttack() {}

// The attacker shapes what it emits; it does not tamper with forwarded packets.
cMessage* MLEvasion::manipulatePacket(cMessage *msg) { return msg; }

double MLEvasion::nextGap() {
    // Gamma-distributed gaps with mean 1/r and coefficient of variation cv.
    // cv -> 0 is periodic (the unshaped flood); cv = 1 is Poisson, which is what
    // a benign consumer's exponential request timer produces.
    double mean = 1.0 / std::max(1e-3, rate);
    if (cv < 0.05) return mean;
    double k = 1.0 / (cv * cv);
    return gamma_d(k, mean / k);
}

int MLEvasion::drawCatalogItem() {
    double u = uniform(0.0, 1.0);
    auto it = std::lower_bound(zipfCdf.begin(), zipfCdf.end(), u);
    return std::min((int)std::distance(zipfCdf.begin(), it), catalogSize - 1);
}

void MLEvasion::emitOne() {
    bool malicious = uniform(0.0, 1.0) >= rho;
    std::string name;
    if (malicious) {
        // Unpopular, never-repeated-in-practice names: each one is a cache miss
        // upstream and, once admitted, displaces a popular entry.
        name = targetPrefix + "/item/" + std::to_string(10000 + intuniform(0, poolSize - 1));
        ++maliciousSent;
    } else {
        // Camouflage: a request indistinguishable from benign catalog demand.
        static const char *prefixes[3] = {"/traffic", "/info", "/content"};
        int item = drawCatalogItem();
        name = std::string(prefixes[item % 3]) + "/item/" + std::to_string(item);
        ++camouflageSent;
    }
    InterestPacket *interest = new InterestPacket();
    interest->setName(name.c_str());
    interest->setNonce(intrand(INT_MAX));
    interest->setInterestLifetime(4.0);
    interest->setTimestamp(simTime());
    interest->setHopCount(0);
    send(interest, "ndnOut");
    stats.packetsGenerated++;

    emitted.push_back({simTime(), malicious});
    while (!emitted.empty() && (simTime() - emitted.front().first).dbl() > featureWindow)
        emitted.pop_front();
}

std::vector<double> MLEvasion::featuresOf(double u, double p, double c) const {
    double r = u / std::max(1e-6, 1.0 - p);
    // Same transforms the monitor applies (FeatureExtractor::getPlaneVector):
    //   t_reqrate   = squash(Interests/s, 50)
    //   c_evictrate = squash(misses/s, 20)
    //   c_missrate  = share of the subject's Interests that miss
    //   c_proberegularity = 1 / (1 + CV of inter-arrival gaps)
    // Unpopular names always miss; popular catalog names hit with the benign
    // hit ratio hPop observed in the baseline campaign.
    const double hPop = 0.28;   // benign catalog hit ratio measured on the baseline
    double missShare = (1.0 - p) + p * (1.0 - hPop);
    return { squash(r, 50.0), squash(r * missShare, 20.0), missShare, 1.0 / (1.0 + c) };
}

double MLEvasion::surrogate(const std::vector<double> &phi) const {
    double z = surB;
    for (size_t i = 0; i < phi.size(); ++i) z += surW[i] * phi[i];
    return sigmoid(z);
}

void MLEvasion::project() {
    // Box constraints on theta = (u, rho, c). u >= uMin keeps the adversarial
    // objective alive; rho <= 1 - u / rMax keeps the total rate r within the
    // radio budget rMax.
    umal = std::max(uMin, std::min(rateMax, umal));
    cv   = std::max(0.0, std::min(cvMax, cv));
    rho  = std::max(0.0, std::min(std::min(rhoMax, 1.0 - umal / rateMax), rho));
    rate = umal / std::max(1e-6, 1.0 - rho);
}

void MLEvasion::adapt() {
    // Operating point: the behavior the attacker actually realized over the last
    // featureWindow seconds, not the nominal target, so MAC and timer effects
    // are part of what it optimizes against.
    if (emitted.size() >= 3) {
        double W = featureWindow;
        double realizedRate = emitted.size() / W;
        long mal = 0;
        for (auto &e : emitted) if (e.second) ++mal;
        double realizedRho = 1.0 - (double)mal / emitted.size();
        std::vector<double> gaps;
        for (size_t i = 1; i < emitted.size(); ++i)
            gaps.push_back((emitted[i].first - emitted[i-1].first).dbl());
        double m = 0.0; for (double g : gaps) m += g; m /= gaps.size();
        double v = 0.0; for (double g : gaps) v += (g - m) * (g - m); v /= gaps.size();
        double realizedCv = (m > 1e-9) ? std::sqrt(v) / m : 0.0;
        // Blend: correct the nominal theta by the realization error.
        double realizedU = realizedRate * (1.0 - realizedRho);
        umal += 0.5 * (realizedU - umal);
        rho  += 0.5 * (realizedRho - rho);
        cv   += 0.5 * (realizedCv - cv);
        project();
    }

    // Projected sign-gradient DESCENT on the surrogate score s(theta): the goal
    // is a benign-looking decision, so every step subtracts the gradient sign.
    const double width[3] = { rateMax - uMin, rhoMax, cvMax };
    for (int it = 0; it < pgdSteps; ++it) {
        double base = surrogate(featuresOf(umal, rho, cv));
        double th[3] = { umal, rho, cv };
        double g[3];
        for (int d = 0; d < 3; ++d) {
            double h = 1e-4 * std::max(1e-3, width[d]);
            double tp[3] = { th[0], th[1], th[2] };
            tp[d] += h;
            g[d] = (surrogate(featuresOf(tp[0], tp[1], tp[2])) - base) / h;
        }
        for (int d = 0; d < 3; ++d) {
            double sgn = (g[d] > 0) - (g[d] < 0);
            th[d] -= stepSize * width[d] * sgn;       // descent, not ascent
        }
        umal = th[0]; rho = th[1]; cv = th[2];
        project();
    }

    lastSurrogate = surrogate(featuresOf(umal, rho, cv));
    if (firstSurrogate < 0) firstSurrogate = initialSurrogate;
    ++adaptations;
    emit(surrogateScoreSignal, lastSurrogate);
    emit(rateSignal, rate);
    emit(rhoSignal, rho);
    emit(cvSignal, cv);
}

void MLEvasion::finish() {
    AttackBase::finish();
    recordScalar("mlEvasionMaliciousSent", maliciousSent);
    recordScalar("mlEvasionCamouflageSent", camouflageSent);
    recordScalar("mlEvasionAdaptations", adaptations);
    recordScalar("mlEvasionFinalRate", rate);
    recordScalar("mlEvasionFinalMaliciousRate", umal);
    recordScalar("mlEvasionFinalRho", rho);
    recordScalar("mlEvasionFinalCv", cv);
    recordScalar("mlEvasionSurrogateInitial", firstSurrogate < 0 ? 0.0 : firstSurrogate);
    recordScalar("mlEvasionSurrogateFinal", lastSurrogate);
}

} // namespace veremivndn
