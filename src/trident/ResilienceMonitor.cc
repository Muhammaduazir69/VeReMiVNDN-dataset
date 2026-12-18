//
// TRIDENT-VNDN - Network resilience monitor (implementation)
//
#include "ResilienceMonitor.h"
#include "../vndn/node/VehicleController.h"
#include <algorithm>
#include <cmath>

namespace veremivndn {

Define_Module(ResilienceMonitor);

ResilienceMonitor::~ResilienceMonitor()
{
    cancelAndDelete(sampleTimer);
    if (csv) { fclose(csv); csv = nullptr; }
}

void ResilienceMonitor::initialize()
{
    sampleInterval    = par("sampleInterval");
    baselineStart     = par("baselineStart");
    attackStart       = par("attackStart");
    attackEnd         = par("attackEnd");
    recoveryThreshold = par("recoveryThreshold");
    csvFile           = par("csvFile").stdstringValue();

    isrSig = registerSignal("isr");
    qSig   = registerSignal("resilienceQ");

    // Resolve CSV path: results/resilience_<config>_<run>.csv unless overridden.
    if (csvFile.empty()) {
        std::string cfg = "run", run = "0";
        try {
            cfg = getEnvir()->getConfigEx()->getVariable("configname");
            run = getEnvir()->getConfigEx()->getVariable("runnumber");
        } catch (...) {}
        csvFile = "results/resilience_" + cfg + "_" + run + ".csv";
    }
    csv = fopen(csvFile.c_str(), "w");
    if (!csv) {
        // Fall back to current directory if results/ is missing.
        std::string base = csvFile.substr(csvFile.find_last_of('/') + 1);
        csv = fopen(base.c_str(), "w");
    }
    if (csv) fprintf(csv, "time,isr,Q,isr_all\n");

    sampleTimer = new cMessage("resilienceSample");
    scheduleAt(simTime() + sampleInterval, sampleTimer);

    EV_INFO << "ResilienceMonitor online: window=" << sampleInterval
            << " baseline[" << baselineStart << "," << attackStart << ") attack["
            << attackStart << "," << attackEnd << "] -> " << csvFile << endl;
}

void ResilienceMonitor::handleMessage(cMessage *msg)
{
    if (msg == sampleTimer) {
        sample();
        scheduleAt(simTime() + sampleInterval, sampleTimer);
    } else {
        delete msg;
    }
}

void ResilienceMonitor::pollConsumers(long &dIssued, long &dSatisfied, long &dIssuedAll, long &dSatisfiedAll)
{
    // Per-vehicle deltas since the previous sample. Summing cumulative
    // counters over the vehicles present at each sample (the earlier
    // implementation) let a departing vehicle remove its whole history from
    // the sum and corrupt that window. The service metric counts BENIGN
    // vehicles only: an attacker's own requests failing under quarantine is
    // the intended effect of the defense, not lost service.
    dIssued = dSatisfied = dIssuedAll = dSatisfiedAll = 0;
    cModule *network = getSystemModule();
    for (cModule::SubmoduleIterator it(network); !it.end(); ++it) {
        cModule *mod = *it;
        if (std::string(mod->getName()) != "vehicle") continue;
        VehicleController *vc = dynamic_cast<VehicleController*>(mod->getSubmodule("controller"));
        if (!vc) continue;
        long iss = vc->getInterestsIssued(), sat = vc->getInterestsSatisfied();
        auto &pv = prevCounts[mod->getFullName()];
        long di = iss - pv.first, ds = sat - pv.second;
        pv = {iss, sat};
        dIssuedAll += di; dSatisfiedAll += ds;
        bool attacker = mod->hasPar("hasAttackModule") && mod->par("hasAttackModule").boolValue();
        if (!attacker) { dIssued += di; dSatisfied += ds; }
    }
}

void ResilienceMonitor::sample()
{
    long dIssued = 0, dSatisfied = 0, dIssuedAll = 0, dSatisfiedAll = 0;
    pollConsumers(dIssued, dSatisfied, dIssuedAll, dSatisfiedAll);
    double isrAll = (dIssuedAll > 0) ? (double)dSatisfiedAll / (double)dIssuedAll : lastISRAll;
    lastISRAll = std::min(1.0, std::max(0.0, isrAll));

    double isr = (dIssued > 0) ? (double)dSatisfied / (double)dIssued : lastISR;
    if (isr < 0.0) isr = 0.0;
    if (isr > 1.0) isr = 1.0;
    lastISR = isr;

    double now = simTime().dbl();
    ts.push_back(now);
    isrs.push_back(isr);
    emit(isrSig, isr);

    // Incremental pre-attack baseline.
    if (simTime() >= baselineStart && simTime() < attackStart) {
        baseSum += isr; baseCnt++;
    }
    if (baselineISR <= 0.0 && simTime() >= attackStart && baseCnt > 0) {
        baselineISR = baseSum / baseCnt;
    }

    double q = 1.0;
    if (baselineISR > 0.0) {
        q = isr / baselineISR;
        if (q < 0.0) q = 0.0;
        if (q > 1.0) q = 1.0;
    }
    qs.push_back(q);
    emit(qSig, q);

    if (csv) { fprintf(csv, "%.3f,%.5f,%.5f,%.5f\n", now, isr, q, lastISRAll); fflush(csv); }
}

void ResilienceMonitor::refreshDisplay() const
{
    char buf[96];
    snprintf(buf, sizeof(buf), "ISR:%.2f Q:%.2f%s", lastISR,
             baselineISR > 0 ? std::min(1.0, lastISR / baselineISR) : 1.0,
             baselineISR > 0 ? "" : " (base)");
    getDisplayString().setTagArg("t", 0, buf);
}

void ResilienceMonitor::finish()
{
    if (csv) { fclose(csv); csv = nullptr; }

    // Recompute baseline if the run never reached attackStart sampling.
    if (baselineISR <= 0.0) {
        double s = 0; int c = 0;
        for (size_t i = 0; i < ts.size(); i++)
            if (ts[i] >= baselineStart.dbl() && ts[i] < attackStart.dbl()) { s += isrs[i]; c++; }
        if (c > 0) baselineISR = s / c;
    }

    // R = AURC: trapezoidal time-average of Q over [attackStart, end of run];
    // R_att: the same average restricted to the attack window [attackStart, attackEnd].
    double aS = attackStart.dbl(), aE = attackEnd.dbl();
    auto aurc = [&](double lo, double hi) {
        double area = 0.0, span = 0.0;
        for (size_t i = 0; i + 1 < ts.size(); i++) {
            if (ts[i] < lo || ts[i+1] > hi + 1e-9) continue;
            double d = ts[i+1] - ts[i];
            area += 0.5 * (qs[i] + qs[i+1]) * d;
            span += d;
        }
        return span > 0 ? area / span : 1.0;
    };
    double R = aurc(aS, ts.empty() ? aS : ts.back());
    double Ratt = aurc(aS, aE);

    // rho: minimum of Q inside the attack window.
    double rho = 1.0;
    for (size_t i = 0; i < ts.size(); i++)
        if (ts[i] > aS && ts[i] <= aE) rho = std::min(rho, qs[i]);

    // TTR (from onset) on the centered 3-sample mean Qbar of Q: if Qbar drops
    // below the threshold within 10 s of onset, TTR is the first later time at
    // which Qbar is back at or above it, minus the onset; 0 if no early drop;
    // censored at (attackEnd - attackStart) if Qbar does not return in time.
    // Identical to code/analyze_campaign.py, which is what the paper reports.
    std::vector<double> qb(qs.size());
    for (size_t i = 0; i < qs.size(); i++)
        qb[i] = (i == 0 || i + 1 == qs.size()) ? qs[i] : (qs[i-1] + qs[i] + qs[i+1]) / 3.0;
    double ttr = 0.0;
    size_t idrop = ts.size();
    for (size_t i = 0; i < ts.size(); i++)
        if (ts[i] > aS && ts[i] <= aS + 10.0 && qb[i] < recoveryThreshold) { idrop = i; break; }
    if (idrop < ts.size()) {
        ttr = aE - aS;
        for (size_t i = idrop + 1; i < ts.size() && ts[i] <= aE; i++)
            if (qb[i] >= recoveryThreshold) { ttr = ts[i] - aS; break; }
    }
    recordScalar("resilienceAttackWindow", Ratt);

    recordScalar("baselineISR", baselineISR);
    recordScalar("finalISR", lastISR);
    recordScalar("resilienceAURC", R);          // R in [0,1], higher is better
    recordScalar("robustness", rho);            // drop depth, higher is better
    recordScalar("timeToRecover", ttr);         // seconds; -1 = never recovered
    recordScalar("samples", (long)ts.size());

    EV_INFO << "TRIDENT resilience: baselineISR=" << baselineISR
            << " R(AURC)=" << R << " rho=" << rho << " TTR=" << ttr << "s" << endl;
}

} // namespace veremivndn
